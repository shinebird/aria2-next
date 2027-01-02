"""Loopback-only integration tests for the paused HTTP source replacement RPCs."""

import argparse
import hashlib
import http.client
import http.server
import json
import os
import socket
import shutil
import sys
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from urllib.parse import urlsplit

DATA = hashlib.shake_256(b"aria2-next replacement fixture").digest(2 * 1024 * 1024)
DIGEST = hashlib.sha256(DATA).digest()
PART = 640 * 1024
LOG = []
WAITING = threading.Event()
RELEASE = threading.Event()
CORRUPT = set()
EXPIRED = set()


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        low, high = 0, len(DATA) - 1
        rng = self.headers.get("Range")
        if rng:
            a, b = rng.removeprefix("bytes=").split("-")
            low, high = int(a), int(b) if b else high
        LOG.append((path, low, high, dict(self.headers.items())))
        if path in ("/redirect", "/redirect307", "/across"):
            self.send_response(302 if path == "/redirect" else 307)
            host = self.server.other if path == "/across" else ""
            self.send_header("Location", host + "/replacement?temp=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/expired" or path in EXPIRED:
            self.send_error(403)
            return
        if path == "/blocked":
            WAITING.set()
            RELEASE.wait(10)
        late = low >= PART
        partial = bool(rng) and path != "/ignore" and not (late and path == "/late200")
        if not partial:
            low, high = 0, len(DATA) - 1
        self.send_response(206 if partial else 200)
        self.send_header("Content-Length", str(high + 1 - low))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Connection", "close")
        self.send_header("Content-Disposition", 'attachment; filename="unexpected.bin"')
        if path == "/html":
            self.send_header("Content-Type", "text/html; charset=utf-8")
        if path == "/encoded":
            self.send_header("Content-Encoding", "gzip")
        if path not in ("/hold-weak", "/weak"):
            changed = path == "/different-tag" or (path == "/late-tag" and late)
            self.send_header("ETag", '"changed"' if changed else '"one"')
        if partial:
            total = len(DATA) + (path == "/size")
            self.send_header("Content-Range", f"bytes {low + (path == '/range')}-{high}/{total}")
        self.end_headers()
        if self.command == "HEAD":
            return
        try:
            if path.startswith("/hold") or (path == "/pause-again" and low == PART):
                count = len(DATA) - 16384 if path == "/hold99" else PART
                self.wfile.write(DATA[low : min(high + 1, low + count)])
                self.connection.settimeout(15)
                self.connection.recv(1)
                return
            payload = DATA[low : high + 1]
            if path in CORRUPT or path == "/wrong":
                payload = bytes([payload[0] ^ 1]) + payload[1:]
            if path == "/middle" and low <= 93012 <= high:
                i = 93012 - low
                payload = payload[:i] + bytes([payload[i] ^ 2]) + payload[i + 1 :]
            if path == "/short":
                payload = payload[: max(0, len(payload) - 1)]
            self.wfile.write(payload)
        except (OSError, ConnectionError):
            pass

    do_HEAD = do_GET


@contextmanager
def site(other=None):
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
        server.other = other
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.03}, daemon=True
        )
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def until(fn, timeout=10):
    limit = time.monotonic() + timeout
    while time.monotonic() < limit:
        if fn():
            return
        time.sleep(0.01)
    raise AssertionError("Timeout waiting for the task state")


@contextmanager
def client(exe, root, *args):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    proc = subprocess.Popen(
        [
            exe,
            "--no-conf",
            "--no-netrc",
            "--enable-rpc",
            "--rpc-secret=test",
            f"--rpc-listen-port={port}",
            "--resume-db=resume.db",
            "--dir=.",
            "--no-proxy=127.0.0.1",
            "--io-threads=2",
            "--disk-cache=0",
            "--file-allocation=none",
            "--save-session=session.txt",
            "--max-tries=1",
            "--quiet",
            *args,
        ],
        cwd=root,
    )

    def call(method, *params, error=False):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            body = json.dumps(
                dict(
                    jsonrpc="2.0",
                    id="test",
                    method=method if "." in method else "aria2." + method,
                    params=["token:test", *params],
                )
            )
            conn.request("POST", "/jsonrpc", body, {"Content-Type": "application/json"})
            result = json.loads(conn.getresponse().read())
            if error is None:
                return result
            assert ("error" in result) == error, (method, result)
            return result.get("error" if error else "result")
        finally:
            conn.close()

    def ready():
        assert proc.poll() is None, proc.returncode
        try:
            return call("getVersion")
        except OSError:
            return False

    call.port = port
    try:
        until(ready)
        yield call
        if proc.poll() is None and not getattr(call, "closing", False):
            call("shutdown")
        assert proc.wait(10) in (0, 7)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait()


def partial(call, origin, name="test.bin", route="/hold", options=None):
    gid = call("addUri", [origin + route], {"out": name, "split": "1", **(options or {})})
    target = len(DATA) - 16384 if route == "/hold99" else PART
    until(lambda: int(call("tellStatus", gid, ["completedLength"])["completedLength"]) == target)
    call("pause", gid)
    until(lambda: call("tellStatus", gid, ["status"])["status"] == "paused")
    return gid


def check(call, gid, url, full=False, error=False, **options):
    return call(
        "aria2next.checkReplacement",
        gid,
        {"uri": url, "verification": "full" if full else "sample", **options},
        error=error,
    )


def apply(call, gid, ticket, resume=True, error=False, **flags):
    return call(
        "aria2next.replaceUri", gid, {"ticket": ticket, "resume": resume, **flags}, error=error
    )


def completed(call, gid, path):
    until(lambda: call("tellStatus", gid, ["status"])["status"] == "complete")
    assert path.stat().st_size == len(DATA)
    assert hashlib.sha256(path.read_bytes()).digest() == DIGEST


def protections(exe, origin, other, root, failures):
    with client(exe, root) as call:
        assert {
            "aria2next.checkReplacement",
            "aria2next.replaceUri",
            "aria2next.cancelReplacement",
        } <= set(call("system.listMethods"))
        gid = partial(
            call,
            origin,
            options={"header": "X-Private: confined", "checksum": "sha-256=" + DIGEST.hex()},
        )
        path = root / "test.bin"
        before = path.read_bytes()
        assert before[:PART] == DATA[:PART]
        old = call("getUris", gid)
        EXPIRED.add("/hold")
        check(call, gid, old[0]["uri"], error=True)
        call("changeUri", gid, 1, [old[0]["uri"]], ["bad"], error=True)
        assert call("getUris", gid) == old
        for route in [
            "/wrong",
            "/size",
            "/ignore",
            "/range",
            "/short",
            "/expired",
            "/encoded",
            "/html",
            "/different-tag",
        ]:
            check(call, gid, origin + route, error=True)
            assert path.read_bytes() == before and call("getUris", gid) == old
        for bad in ("", "file:///abc", "ftp://invalid/a", "http://a:b@127.0.0.1/x", "not a url"):
            check(call, gid, bad, error=True)
        check(call, gid, origin + "/middle", full=True, error=True)
        r = check(call, gid, origin + "/different-tag", full=True)
        assert int(r["checkedBytes"]) == PART and r["status"] == "verified"
        first = r["ticket"]
        r = check(call, gid, origin + "/replacement")
        assert int(r["checkedBytes"]) <= 262144 and r["etagMatched"]
        apply(call, gid, first, error=True)
        with closing(sqlite3.connect(root / "resume.db")) as db, db:
            db.execute(
                "CREATE TRIGGER reject_sources BEFORE INSERT ON task_sources "
                "BEGIN SELECT RAISE(ABORT, 'fixture'); END"
            )
            db.commit()
            for i in range(failures):
                if i:
                    r = check(call, gid, origin + "/replacement")
                apply(call, gid, r["ticket"], error=True)
                assert call("getUris", gid) == old and path.read_bytes() == before
                assert db.execute("SELECT uri FROM task_sources").fetchall() == [(old[0]["uri"],)]
                assert not db.execute(
                    "SELECT 1 FROM task_proto_ext WHERE proto_ns='http-replacement'"
                ).fetchall()
            db.execute("DROP TRIGGER reject_sources")
        r = check(call, gid, origin + "/replacement")
        os.utime(path, (1000000000, 1000000000))
        apply(call, gid, r["ticket"], error=True)
        LOG.clear()
        check(call, gid, origin + "/across")
        assert any(
            path == "/across" and "x-private" in {k.lower() for k in headers}
            for path, _, _, headers in LOG
        )
        assert not any(
            path == "/replacement" and "x-private" in {k.lower() for k in headers}
            for path, _, _, headers in LOG
        )
        LOG.clear()
        r = check(call, gid, other + "/redirect?sig=123")
        assert not any(k.lower() == "x-private" for *_, headers in LOG for k in headers)
        # Hold SQLite's writer slot long enough to issue conflicting RPCs from
        # another client. Nothing new may be published until the DB commit.
        with ThreadPoolExecutor(max_workers=1) as worker, closing(
            sqlite3.connect(root / "resume.db")
        ) as db, db:
            db.execute("BEGIN IMMEDIATE")
            op = worker.submit(apply, call, gid, r["ticket"], False)
            try:
                time.sleep(0.12)
                assert not op.done()
                assert call("getUris", gid) == old
                call("unpause", gid, error=True)
                call("remove", gid, error=True)
                call("changeUri", gid, 1, [], [origin + "/extra"], error=True)
                call("aria2next.relocate", gid, {"out": "race.bin"}, error=True)
                check(call, gid, origin + "/replacement", error=True)
                assert path.read_bytes() == before
            finally:
                db.rollback()
            assert op.result(5)["updated"]
        apply(call, gid, r["ticket"], error=True)
        assert call("tellStatus", gid, ["status"])["status"] == "paused"
        assert call("getUris", gid)[0]["uri"] == other + "/redirect?sig=123"
        assert path.read_bytes() == before
        call("saveSession")
    with client(exe, root, "--input-file=session.txt") as call:
        until(lambda: call("tellWaiting", 0, 1))
        assert call("getUris", gid)[0]["uri"] == other + "/redirect?sig=123"
        assert call("getOption", gid)["checksum"] == "sha-256=" + DIGEST.hex()
        CORRUPT.add("/replacement")
        call("unpause", gid)
        until(lambda: call("tellStatus", gid, ["status"])["status"] == "paused")
        assert path.read_bytes() == before and not (root / "unexpected.bin").exists()
        CORRUPT.clear()
        LOG.clear()
        call("unpause", gid)
        completed(call, gid, path)
        assert any(a == PART and b == len(DATA) - 1 for _, a, b, _ in LOG), LOG
        assert not any(k.lower() == "x-private" for *_, headers in LOG for k in headers)
        assert not any(route == "/hold" for route, *_ in LOG)
        EXPIRED.clear()
        check(call, gid, origin + "/replacement", error=True)
        gid = partial(call, origin, "weak.bin", "/hold-weak")
        r = check(call, gid, origin + "/weak")
        assert r["requiresConfirmation"]
        apply(call, gid, r["ticket"], error=True)
        apply(call, gid, r["ticket"], confirmSampled=True)
        completed(call, gid, root / "weak.bin")
        gid = partial(call, origin, "mirrors.bin", "/hold99")
        uris = [origin + "/replacement", other + "/replacement"]
        r = call("aria2next.checkReplacement", gid, {"uris": uris})
        apply(call, gid, r["ticket"])
        completed(call, gid, root / "mirrors.bin")
        gid = partial(call, origin, "move.bin")
        r = check(call, gid, origin + "/redirect307")
        apply(call, gid, r["ticket"], False)
        stale = check(call, gid, origin + "/replacement")
        call("aria2next.relocate", gid, {"dir": str(root / "moved"), "out": "new.bin"})
        apply(call, gid, stale["ticket"], error=True)
        call("unpause", gid)
        completed(call, gid, root / "moved" / "new.bin")
        assert not (root / "move.bin").exists()
    print(
        "identity, restart, redirects, relocate, 99%, mirrors and weak validators passed.",
        "Rollback trials",
        failures,
        flush=True,
    )


def after_commit(exe, origin, root):
    path = root / "test.bin"
    with client(exe, root) as call:
        gid = partial(call, origin)
        before = path.read_bytes()
        # Samples pass. Only a real missing segment returns a changed response.
        for route in ("/late-tag", "/late200"):
            r = check(call, gid, origin + route)
            apply(call, gid, r["ticket"])
            until(lambda: call("tellStatus", gid, ["status"])["status"] == "paused")
            assert path.read_bytes() == before
            assert not (root / "test.bin.1").exists()
        r = check(call, gid, origin + "/replacement", True)
        apply(call, gid, r["ticket"], False)
        call("saveSession")
    with path.open("r+b") as file:
        file.seek(93012)  # Unsampled byte. Keep the file length unchanged.
        file.write(bytes([DATA[93012] ^ 2]))
    os.utime(path, (1000000000, 1000000000))
    bad = path.read_bytes()
    with client(exe, root, "--input-file=session.txt") as call:
        until(lambda: call("tellWaiting", 0, 1))
        call("unpause", gid)
        until(lambda: call("tellStatus", gid, ["status"])["status"] == "paused")
        assert path.read_bytes() == bad
        check(call, gid, origin + "/replacement", error=True)
        check(call, gid, origin + "/replacement", full=True, error=True)
        path.write_bytes(before)
        r = check(call, gid, origin + "/pause-again", True)
        apply(call, gid, r["ticket"])
        until(
            lambda: int(call("tellStatus", gid, ["completedLength"])["completedLength"]) == 2 * PART
        )
        call("pause", gid)
        until(lambda: call("tellStatus", gid, ["status"])["status"] == "paused")
        call("unpause", gid)
        completed(call, gid, path)
    print("post-commit mutation, actual segment overrides and second pause passed", flush=True)


def expiry(exe, origin, root):
    with client(exe, root) as call:
        gid = partial(call, origin)
        old = call("getUris", gid)
        r = check(call, gid, origin + "/replacement", requestId="expire")
        assert r["expiresIn"] == 120
        time.sleep(121)
        call(
            "aria2next.checkReplacement", gid, {"progress": True, "requestId": "expire"}, error=True
        )
        apply(call, gid, r["ticket"], error=True)
        assert call("getUris", gid) == old
        assert (root / "test.bin").read_bytes()[:PART] == DATA[:PART]
    print("120s ticket expiry passed", flush=True)


def sparse(exe, origin, root):
    with client(exe, root) as call:
        gid = partial(call, origin, "sparse.bin")
        path = root / "sparse.bin"
        intervals = [(0, 131072), (524288, 262144), (len(DATA) - 262144, 262144)]
        buf = bytearray(len(DATA))
        for start, size in intervals:
            buf[start : start + size] = DATA[start : start + size]
        assert sum(n for _, n in intervals) == PART
        path.write_bytes(buf)
        with closing(sqlite3.connect(root / "resume.db")) as db, db:
            packed = b"".join(struct.pack("<QQ", off, n) for off, n in intervals)
            db.execute("UPDATE task_ranges SET packed_intervals=?", (packed,))
        LOG.clear()
        r = check(call, gid, origin + "/replacement", True)
        assert [(a, b + 1 - a) for _, a, b, _ in LOG] == intervals, LOG
        assert int(r["checkedBytes"]) == PART
        with closing(sqlite3.connect(root / "resume.db")) as db, db:
            db.execute("UPDATE task_ranges SET packed_intervals=?", (packed[:-16],))
            db.commit()
            apply(call, gid, r["ticket"], error=True)
            db.execute("UPDATE task_ranges SET packed_intervals=?", (packed,))
        assert path.read_bytes() == buf
        r = check(call, gid, origin + "/replacement")
        apply(call, gid, r["ticket"], False)
        path.rename(root / "saved")
        check(call, gid, origin + "/replacement", error=True)
        call("unpause", gid)
        until(lambda: call("tellStatus", gid, ["status"])["status"] == "paused")
        assert not path.exists()
        (root / "saved").rename(path)
        LOG.clear()
        call("unpause", gid)
        completed(call, gid, path)
        missing = [(131072, 524288), (786432, len(DATA) - 262144)]
        writes = [(a, b + 1) for _, a, b, _ in LOG if any(lo <= a < hi for lo, hi in missing)]
        assert sorted(writes) == missing, LOG
        assert not any(a < hi and b + 1 > hi for _, a, b, _ in LOG for _, hi in missing), LOG
    print("sparse ranges, changed checkpoint, missing local file passed", flush=True)


def run_checks(exe, origin, root, count):
    with client(exe, root) as call, ThreadPoolExecutor(max_workers=4) as executor:

        def editing(index):
            return call(
                "addUri", [origin + "/replacement"], {"pause": "true", "out": f"queued-{index}"}
            )

        def start(gid):
            WAITING.clear()
            RELEASE.clear()
            future = executor.submit(
                check, call, gid, origin + "/blocked", False, True, requestId="pending"
            )
            assert WAITING.wait(5)
            return future

        gid = editing(0)
        for i in range(count):
            op = start(gid)
            try:
                assert (
                    call(
                        "aria2next.checkReplacement",
                        gid,
                        {"requestId": "pending", "progress": True},
                    )["status"]
                    == "checking"
                )
                call("aria2next.cancelReplacement", gid, "not-mine")
                check(call, gid, origin + "/replacement", error=True)
                call("aria2next.cancelReplacement", gid, "pending")
                assert op.result(4)
            finally:
                RELEASE.set()
            before = check(call, gid, origin + "/replacement")["ticket"]
            after = check(call, gid, origin + "/replacement")["ticket"]
            apply(call, gid, before, error=True)
            apply(call, gid, after, False)
            if i % 2 == 0:
                future = start(gid)
                try:
                    call("forceRemove", gid)
                    assert future.result(4)
                finally:
                    RELEASE.set()
                gid = editing(i + 1)
        ids = [gid, editing(count + 1), editing(count + 2)]
        for i in range(max(1, count // 2)):
            WAITING.clear()
            RELEASE.clear()
            offset = len(LOG)
            ops = [
                executor.submit(check, call, key, origin + "/blocked", False, True)
                for key in ids[:2]
            ]
            try:
                until(lambda: len(LOG) >= offset + 2)
                check(call, ids[2], origin + "/replacement", error=True)
                for key in ids[:2]:
                    call("aria2next.cancelReplacement", key)
                for op in ops:
                    assert op.result(4)
            finally:
                RELEASE.set()
            ticket = check(call, gid, origin + "/replacement")["ticket"]
            start_gate = threading.Barrier(2)

            def commit():
                start_gate.wait(4)
                return apply(call, gid, ticket, False, error=None)

            racing = [executor.submit(commit) for _ in range(2)]
            replies = [op.result(5) for op in racing]
            assert sum(bool(r.get("result", {}).get("updated")) for r in replies) == 1, replies
            assert sum("error" in r for r in replies) == 1, replies
        print(
            "cancel and stale tickets",
            count,
            "remove",
            (count + 1) // 2,
            "multi and dual commit",
            max(1, count // 2),
            flush=True,
        )


def shutdown(exe, origin, root, count):
    for i in range(count):
        with client(exe, root) as call, ThreadPoolExecutor(max_workers=1) as executor:
            WAITING.clear()
            RELEASE.clear()
            gid = call("addUri", [origin + "/replacement"], {"pause": "true", "out": f"exit{i}"})
            op = executor.submit(check, call, gid, origin + "/blocked", False, True)
            try:
                assert WAITING.wait(5)
                call("forceShutdown" if i % 2 else "shutdown")
                call.closing = True
                try:
                    op.result(5)
                except (ConnectionError, http.client.HTTPException):
                    pass
            finally:
                RELEASE.set()
    print("shutdown", count, flush=True)


# Optional stress fixture; Node's server accepts only HTTP/2 over TLS.
def h2(exe, origin, root, count):
    openssl = shutil.which("openssl") or str(Path(sys.prefix) / "Library" / "bin" / "openssl.exe")
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ],
        env={**os.environ, "OPENSSL_CONF": os.devnull},
        cwd=root,
        check=True,
        stderr=subprocess.PIPE,
    )
    (root / "data.bin").write_bytes(DATA)
    js = """
const h2 = require('node:http2'), fs = require('node:fs');
const data = fs.readFileSync('data.bin')
const server = h2.createSecureServer({key:fs.readFileSync('key.pem'), cert:fs.readFileSync('cert.pem')})
server.on('session', sess => sess.on('error', () => {}))
server.on('stream',(s,h) => {
  s.on('error',()=>{})
  const path = h[':path']
  const [from,to] = (h.range || 'bytes=0-').slice(6).split('-')
  const lo = Number(from), hi = to ? Number(to) : data.length-1
  fs.appendFileSync('requests',path+' '+lo+' '+hi+'\\n')
  if(path==='/headers') return
  s.respond({':status':206, etag:'"one"', 'content-length':hi-lo+1,
    'content-range':'bytes '+lo+'-'+hi+'/'+data.length})
  if(path==='/body') s.write(data.subarray(lo,lo+1))
  else s.end(data.subarray(lo,hi+1))
})
server.listen(0,'127.0.0.1',()=> console.log(server.address().port))
"""
    peer = subprocess.Popen(["node", "-e", js], cwd=root, stdout=subprocess.PIPE, text=True)
    try:
        host = "https://127.0.0.1:" + str(int(peer.stdout.readline()))
        log = root / "requests"
        log.touch()
        with client(
            exe, root, "--check-certificate=false", "--enable-http2=true"
        ) as call, ThreadPoolExecutor(max_workers=2) as executor:
            gid = partial(call, origin, "h2.bin")
            for i in range(count):
                before = log.stat().st_size
                route = "/headers" if i % 2 == 0 else "/body"
                op = executor.submit(check, call, gid, host + route, True, True)
                until(lambda: log.stat().st_size > before or op.done())
                assert log.stat().st_size > before
                call("aria2next.cancelReplacement", gid)
                assert op.result(5)
                assert (root / "h2.bin").read_bytes()[:PART] == DATA[:PART]
            ok = check(call, gid, host + "/ok", True)
            apply(call, gid, ok["ticket"])
            completed(call, gid, root / "h2.bin")
            assert f"/ok {PART} {len(DATA)-1}" in log.read_text()
            gid = call("addUri", [host + "/ok"], {"out": "downgrade.bin", "pause": "true"})
            risk = check(call, gid, origin + "/replacement")
            assert risk["downgrade"]
            apply(call, gid, risk["ticket"], error=True)
            apply(call, gid, risk["ticket"], False, confirmDowngrade=True)
    finally:
        peer.terminate()
        peer.wait()
    print(
        "H2 cancellation, verified full H2 replacement and downgrade confirmation",
        count,
        flush=True,
    )


def rate_limit(exe, origin, root):
    with client(exe, root) as call, ThreadPoolExecutor(max_workers=1) as executor:
        gid = partial(call, origin)
        original = call("getUris", gid)
        call("changeOption", gid, {"max-download-limit": "64K"})
        op = executor.submit(
            check, call, gid, origin + "/replacement", True, True, requestId="slow"
        )
        time.sleep(0.45)
        assert not op.done()
        progress = call("aria2next.checkReplacement", gid, {"requestId": "slow", "progress": True})
        assert 0 <= int(progress["checkedBytes"]) < PART
        call("aria2next.cancelReplacement", gid, "slow")
        assert op.result(3)
        assert call("getUris", gid) == original
        assert (root / "test.bin").read_bytes()[:PART] == DATA[:PART]
        call("changeOption", gid, {"max-download-limit": "0"})
        ticket = check(call, gid, origin + "/replacement", True)["ticket"]
        call("changeOption", gid, {"max-download-limit": "1M"})
        apply(call, gid, ticket, error=True)
        assert call("getUris", gid) == original
    print("throttled verification, cancellation and option invalidation passed", flush=True)


def repeated(exe, origin, root, count):
    with client(exe, root) as call:
        for i in range(count):
            name = f"part-{i}.bin"
            gid = partial(call, origin, name, "/hold99" if i % 2 else "/hold")
            valid = check(call, gid, origin + "/replacement", full=i % 3 == 1)
            apply(call, gid, valid["ticket"])
            completed(call, gid, root / name)
    print("completed replacements", count, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    parser.add_argument("--stress", action="store_true")
    parser.add_argument(
        "--case",
        choices=(
            "protections",
            "after",
            "sparse",
            "cancel",
            "shutdown",
            "repeated",
            "rate",
            "h2",
            "expiry",
            "all",
        ),
        default="all",
    )
    args = parser.parse_args()
    app = args.exe.resolve()
    with site() as b, site(b) as a:
        if args.case == "expiry":
            with tempfile.TemporaryDirectory() as folder:
                expiry(app, a, Path(folder))
        if args.case == "h2":
            with tempfile.TemporaryDirectory() as folder:
                h2(app, a, Path(folder), 180 if args.stress else 4)
        for key, fn in (
            ("protections", lambda d: protections(app, a, b, d, 20 if args.stress else 1)),
            ("sparse", lambda d: sparse(app, a, d)),
            ("after", lambda d: after_commit(app, a, d)),
            ("rate", lambda d: rate_limit(app, a, d)),
            ("cancel", lambda d: run_checks(app, a, d, 100 if args.stress else 3)),
            ("shutdown", lambda d: shutdown(app, a, d, 50 if args.stress else 2)),
            ("repeated", lambda d: repeated(app, a, d, 30 if args.stress else 2)),
        ):
            if args.case in (key, "all"):
                with tempfile.TemporaryDirectory() as folder:
                    fn(Path(folder))
