"""Process-level resume, seeding and shared bandwidth checks. All peers are local."""
import base64
import hashlib
import http.client
import http.server
import json
from contextlib import closing, contextmanager
from pathlib import Path
import random
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

from BitTorrentTransferTest import (ARIA, BODY, COMMON, EXE, TAIL, Tracker, client, free_port,
                                   notifications, seeder, stop, torrent, wait)

MIB = 1 << 20
PAYLOAD = random.Random(63).randbytes(8 * MIB)
HTTP_DATA = PAYLOAD * 2


class Origin(Tracker):
    def request_data(self):
        if self.path != "/bulk":
            return super().request_data()
        self.send_response(200)
        self.send_header("Content-Length", str(len(HTTP_DATA)))
        self.end_headers()
        if self.command == "GET":
            try:
                self.wfile.write(HTTP_DATA)
            except ConnectionError:
                pass

    do_GET = do_HEAD = request_data


@contextmanager
def engine(folder, *extra, restore=(), listen=None, exe=EXE):
    folder.mkdir(exist_ok=True)
    port = free_port()
    args = [exe, *COMMON, "--enable-rpc", "--rpc-secret=local", f"--rpc-listen-port={port}",
            f"--listen-port={listen or free_port()}",
            *(["--resume-db=state.db", *LEGACY_BACKEND] if exe == EXE else []), "--save-session=state",
            "--rpc-save-upload-metadata=false", "--auto-save-interval=1", "--seed-ratio=0",
            *(["-i", "state"] if restore else []), *extra]
    rpc = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    with (folder / "log").open("ab") as out, closing(rpc):
        proc = subprocess.Popen(args, cwd=folder, stdout=out, stderr=out)

        def call(method, *params, error=False, probing=False):
            # Keep short startup probes and the reference client on separate connections.
            con = rpc
            if method == "getVersion" or exe != EXE:
                timeout = 0.1 if method == "getVersion" else 5
                con = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
            try:
                con.request("POST", "/jsonrpc", json.dumps({"jsonrpc": "2.0", "id": 1,
                            "method": "aria2." + method, "params": ["token:local", *params]}))
                obj = json.loads(con.getresponse().read())
                if probing and obj.get("error") == {"code": 1, "message": "GID not found"}:
                    return None
                assert ("error" in obj) == error, (method, obj)
                if probing:
                    assert isinstance(obj.get("result"), dict), (method, obj)
                return obj.get("result")
            finally:
                if con is not rpc:
                    con.close()

        def ready():
            assert proc.poll() is None, proc.returncode
            try:
                if not call("getVersion"):
                    return False
            except OSError:
                return None
            # The RPC listener starts before the asynchronous session import.
            # Check every expected GID within the same startup wait.
            for gid in restore:
                s = call("tellStatus", gid, ["gid"], probing=True)
                if s is None:
                    return False
                assert s["gid"] == gid, s
            return True

        try:
            wait(ready)
            call.port = port
            yield call, proc
            if proc.poll() is None:
                call("shutdown")
                assert proc.wait(15) in (0, 7)
        except BaseException:
            print("client log", (folder / "log").read_bytes()[-1600:])
            if (folder / "state").exists():
                print("session", (folder / "state").read_text()[:800])
            raise
        finally:
            stop(proc)


def row(folder, statement, *args):
    connection = sqlite3.connect(folder / "state.db", timeout=4)
    try:
        with connection:
            return connection.execute(statement, args).fetchone()
    finally:
        connection.close()


def status(call, gid, state="active"):
    s = call("tellStatus", gid)
    assert s["status"] != "error", s
    return s if s["status"] == state else None


def seeding(call, gid):
    s = status(call, gid)
    return s and s["seeder"] == "true"


def verify(file, expected=PAYLOAD):
    assert file.stat().st_size == len(expected)
    assert hashlib.sha256(file.read_bytes()).digest() == hashlib.sha256(expected).digest()


def reference(root, server, url, path):
    for detach in ("false", "true"):
        folder = root / ("reference-" + detach)
        folder.mkdir()
        (folder / "bulk.bin").write_bytes(PAYLOAD)
        with engine(folder, "-j1", "--check-integrity=true", "--bt-detach-seed-only=" + detach,
                    "-T", path, exe=ARIA) as (call, _):
            gid = wait(lambda: call("tellActive"))[0]["gid"]
            wait(lambda: seeding(call, gid))
            queued = call("addUri", [url + "/plain"])
            target = "waiting" if detach == "false" else "complete"
            wait(lambda: status(call, queued, target))
            print("aria2c detach", detach, target, flush=True)
            call("remove", gid)
            wait(lambda: status(call, queued, "complete"))
    folder = root / "reference-selected"
    folder.mkdir()
    (folder / "parts/sub").mkdir(parents=True)
    (folder / "parts/sub/tail.dat").write_bytes(TAIL)
    path = root / "selected.torrent"
    path.write_bytes(torrent("parts", BODY, url + "/announce", True)[0])
    # The first selected piece spans the first and second file.
    (folder / "parts/first.dat").write_bytes(BODY[:-len(TAIL)])
    result = subprocess.run(client(ARIA, "--check-integrity=true", "--select-file=2",
                                   "--quiet=true", "-T", path), cwd=folder, timeout=15)
    assert result.returncode == 0
    print("aria2c selected files and seed-time=0 passed", flush=True)


def recovery(root, server, url):
    folder = root / "restore"
    raw, digest = torrent("parts", BODY, url + "/announce", True)
    encoded = base64.b64encode(raw).decode()
    never = "magnet:?xt=urn:btih:" + "45" * 20
    with engine(folder) as (call, _):
        gid = call("addTorrent", encoded, [], {"pause": "true", "select-file": "2",
                                              "index-out": "2=chosen.dat", "seed-time": "0"})
        meta = call("addUri", [never])
        wait(lambda: status(call, meta))
        call("addUri", ["bt-resume:" + gid + ":" + digest], error=True)
    session = (folder / "state").read_text()
    assert "bt-resume:" + gid + ":" + digest in session and not list(folder.glob("*.torrent"))
    (folder / "mismatch").write_text(session.replace(digest, "00" * 20))
    bad = subprocess.run([EXE, *COMMON, "--resume-db=state.db", "-i", "mismatch", "--stop=4"],
                         cwd=folder, timeout=10, capture_output=True)
    assert bad.returncode != 0 and b"mismatched" in bad.stdout + bad.stderr, bad
    with engine(folder, restore=(gid, meta)) as (call, _):
        wait(lambda: status(call, meta))
        s = wait(lambda: status(call, gid, "paused"))
        assert s["infoHash"] == digest
        files = call("getFiles", gid)
        assert [f["selected"] for f in files] == ["false", "true"]
        assert Path(files[1]["path"]).name == "chosen.dat"
        call("remove", meta)
        wait(lambda: status(call, meta, "removed"))
        wait(lambda: not row(folder, "SELECT 1 FROM tasks WHERE gid=?", meta))
        src = root / "parts-seed"
        (src / "parts/sub").mkdir(parents=True)
        (src / "parts/first.dat").write_bytes(BODY[:-len(TAIL)])
        (src / "parts/sub/tail.dat").write_bytes(TAIL)
        path = root / "parts.torrent"
        path.write_bytes(raw)
        with seeder(src, path, server):
            call("unpause", gid)
            wait(lambda: status(call, gid, "complete"))
        assert (folder / "chosen.dat").read_bytes() == TAIL
    assert not (folder / "state").read_text().strip()
    print("metadata, uploaded torrent, selection, removal and paused restart passed", flush=True)


def snapshot(folder):
    return row(folder, "SELECT t.gid,t.downloaded_bytes,e.payload_blob FROM tasks t "
                       "JOIN task_proto_ext e USING(task_id) WHERE e.proto_ns='bt.resume'")


def resume_download(root, server, src, path):
    folder = root / "download"
    local = root / "ephemeral.torrent"
    local.write_bytes(path.read_bytes())
    with seeder(src, path, server), engine(folder, "--max-bt-download-limit=1M", "-T", local) as (call, _):
        gid = wait(lambda: call("tellActive"))[0]["gid"]
        wait(lambda: (s := snapshot(folder)) and s[1] >= MIB)
        call("pause", gid)
        wait(lambda: status(call, gid, "paused"))
        local.unlink()
    saved = snapshot(folder)
    assert saved[0] == gid and MIB <= saved[1] < len(PAYLOAD) and saved[2]
    target = folder / "bulk.bin"
    with engine(folder, restore=(gid,)) as (call, _):
        paused = wait(lambda: status(call, gid, "paused"))
        completed = int(paused["completedLength"])
        entry = call("getFiles", gid)[0]
        print("partial pause", target.stat().st_size, "bytes on disk,", completed,
              "verified,", entry["completedLength"], "reported for file", flush=True)
        assert MIB <= completed < len(PAYLOAD) and int(entry["completedLength"]) == completed
    with target.open("r+b") as f:
        f.write(b"bad data")
    with seeder(src, path, server), engine(folder, "--max-bt-download-limit=1M", restore=(gid,)) as (call, proc):
        call("unpause", gid)
        wait(lambda: status(call, gid))
        wait(lambda: (s := snapshot(folder)) and s[1] > saved[1])
        call("saveSession")
        proc.kill()
        proc.wait(8)
    with seeder(src, path, server), engine(folder, "--seed-time=0", restore=(gid,)) as (call, _):
        wait(lambda: status(call, gid, "complete"), 35)
    verify(target)
    assert len(list(folder.glob("bulk*.bin"))) == 1
    print("deleted source, changed piece, forced termination and verified recheck passed", flush=True)


def clean_pause(root, server, url):
    folder = root / "clean"
    folder.mkdir()
    (folder / "data.bin").write_bytes(b"keep")
    src = root / "clean-seed"
    src.mkdir()
    (src / "data.bin").write_bytes(BODY)
    raw, digest = torrent("data.bin", BODY, url + "/announce")
    path = root / "clean.torrent"
    path.write_bytes(raw)
    with seeder(src, path, server), engine(folder) as (call, _):
        gid = call("addTorrent", base64.b64encode(raw).decode())
        wait(lambda: seeding(call, gid))
        call("pause", gid)
        wait(lambda: status(call, gid, "paused"))
    assert snapshot(folder)[1] == len(BODY)
    with engine(folder, restore=(gid,)) as (call, _):
        s = wait(lambda: status(call, gid, "paused"))
        assert int(s["completedLength"]) == len(BODY), s
        filename = "data." + digest[:10] + ".bin"
        assert Path(call("getFiles", gid)[0]["path"]).name == filename
        call("changeOption", gid, {"seed-time": "0"})
        with notifications(call.port) as events:
            call("unpause", gid)
            wait(lambda: status(call, gid, "complete"))
            seen = events(gid)
            assert seen == ["aria2.onDownloadStart", "aria2.onDownloadComplete"], seen
        assert (folder / "data.bin").read_bytes() == b"keep"
        assert (folder / filename).read_bytes() == BODY
        print("clean pause, renamed path, saved pieces and single completion event passed", flush=True)


def failure(root, raw):
    folder = root / "rollback"
    with engine(folder) as (call, _):
        gid = call("addTorrent", base64.b64encode(raw).decode())
        wait(lambda: snapshot(folder))
        before = snapshot(folder)
        row(folder, "CREATE TRIGGER fail_ext BEFORE INSERT ON task_proto_ext "
                    "WHEN NEW.proto_ns='bt.resume' BEGIN SELECT RAISE(ABORT,'checkpoint fault'); END")
        call("pause", gid)
        error = wait(lambda: status(call, gid, "paused"))
        assert "checkpoint fault" in error.get("errorMessage", ""), error
        assert snapshot(folder) == before
        row(folder, "DROP TRIGGER fail_ext")
        call("remove", gid)
        wait(lambda: not snapshot(folder))
    assert b"checkpoint fault" in (folder / "log").read_bytes()
    print("failed checkpoint rolled back and removal persisted", flush=True)


def seed_only(root, server, path, url):
    folder = root / "seed-only"
    folder.mkdir()
    (folder / "bulk.bin").write_bytes(PAYLOAD)
    args = ("-j1", "--check-integrity=true", "--bt-detach-seed-only=false")
    with engine(folder, *args, "-T", path) as (call, _):
        gid = wait(lambda: call("tellActive"))[0]["gid"]
        wait(lambda: seeding(call, gid))
        queued = call("addUri", [url + "/plain"])
        assert status(call, queued, "waiting")
        time.sleep(1.3)
    assert row(folder, "SELECT seed_seconds FROM tasks WHERE gid=?", gid)[0] >= 1
    server.ready = threading.Event()
    server.seed_port = free_port()
    with engine(folder, "-j1", "--bt-detach-seed-only=true", "--max-overall-upload-limit=2M",
                "--max-bt-upload-limit=1M", restore=(gid, queued), listen=server.seed_port) as (call, _):
        wait(lambda: seeding(call, gid))
        wait(lambda: status(call, queued, "complete"))
        assert server.ready.wait(10)
        out = root / "reverse"
        out.mkdir()
        start = time.monotonic()
        got = subprocess.run(client(ARIA, "--quiet=true", "-T", path), cwd=out, timeout=42)
        elapsed = time.monotonic() - start
        assert got.returncode == 0 and elapsed >= 6, (got.returncode, elapsed)
        verify(out / "bulk.bin")
        wait(lambda: int(call("tellStatus", gid)["uploadLength"]) >= len(PAYLOAD))
        call("pause", gid)
        wait(lambda: status(call, gid, "paused"))
    with engine(folder, restore=(gid,)) as (call, _):
        s = wait(lambda: status(call, gid, "paused"))
        assert int(s["uploadLength"]) >= len(PAYLOAD)
        call("changeOption", gid, {"seed-ratio": "0.5"})
        call("unpause", gid)
        wait(lambda: status(call, gid, "complete"))
    print("seed restart, queue slots, reverse transfer, upload cap and ratio passed", elapsed, flush=True)


def mixed(root, server, src, path, url):
    folder = root / "mixed"
    with seeder(src, path, server), engine(folder, "--max-overall-download-limit=1M",
                                          "--max-bt-download-limit=768K", "--seed-time=0") as (call, _):
        bt = call("addTorrent", base64.b64encode(path.read_bytes()).decode())
        wait(lambda: int(call("tellStatus", bt)["completedLength"]) >= 2 * MIB)
        http = call("addUri", [url + "/bulk"], {"split": "1"})
        samples = []
        start = time.monotonic()
        while time.monotonic() - start < 38:
            a, b = [call("tellStatus", key) for key in (bt, http)]
            assert "error" not in {a["status"], b["status"]}, (a, b)
            samples.append((time.monotonic()-start, int(a["completedLength"]), int(b["completedLength"])))
            if a["status"] == b["status"] == "complete":
                break
            time.sleep(.5)
        window = [p for p in samples if p[0] >= 1 and p[1] < len(PAYLOAD) and p[2] < len(HTTP_DATA)]
        assert len(window) >= 8, samples

        def rates(first, last):
            return [(last[i] - first[i]) / (last[0] - first[0]) / MIB for i in (1, 2)]

        # BT reports verified pieces in batches. Estimate the slope across the
        # whole overlap window so a single delayed update cannot dominate it.
        mean = sum(p[0] for p in window) / len(window)
        variance = sum((p[0] - mean) ** 2 for p in window)
        speed = [sum((p[0] - mean) * p[i] for p in window) / variance / MIB for i in (1, 2)]
        burst = max(sum(rates(x, y)) for x, y in zip(samples, samples[2:]))
        tail = [p for p in samples if p[1] == len(PAYLOAD)]
        assert len(tail) >= 3, samples
        recovered = rates(tail[0], tail[-1])[1]
        print("mixed MiB/s", speed, "peak ~1s", burst, "recovered HTTP", recovered,
              "elapsed", samples[-1][0], flush=True)
        assert min(speed) > .2 and .65 < sum(speed) < 1.17, samples
        assert recovered > .65, tail
        assert samples[-1][1:] == (len(PAYLOAD), len(HTTP_DATA)), samples
        verify(folder / "bulk", HTTP_DATA)
        verify(folder / "bulk.bin")


def timed_seed(root, path):
    folder = root / "seed-time"
    folder.mkdir()
    (folder / "bulk.bin").write_bytes(PAYLOAD)
    with engine(folder, "--check-integrity=true", "--seed-time=0.04", "-T", path) as (call, _):
        gid = wait(lambda: call("tellActive"))[0]["gid"]
        wait(lambda: seeding(call, gid))
        start = time.monotonic()
        wait(lambda: status(call, gid, "complete"), 9)
        elapsed = time.monotonic() - start
        assert 1.7 < elapsed < 5, elapsed
        print("seed-time=0.04 minutes", elapsed, flush=True)


LEGACY_BACKEND = []


if __name__ == "__main__":
    # BtResumeTest specifically verifies legacy libtorrent bt.resume persistence.
    LEGACY_BACKEND = ["--bt-backend=libtorrent"]
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as tracker:
        threading.Thread(target=tracker.serve_forever, daemon=True).start()
        try:
            tracker.seed_port = free_port()
            tracker.ready = threading.Event()
            root = Path(tmp)
            url = f"http://127.0.0.1:{tracker.server_port}"
            src = root / "source"
            src.mkdir()
            (src / "bulk.bin").write_bytes(PAYLOAD)
            path = root / "bulk.torrent"
            raw, _ = torrent("bulk.bin", PAYLOAD, url + "/announce")
            path.write_bytes(raw)
            cases = [(reference, root, tracker, url, path), (recovery, root, tracker, url), (failure, root, raw),
                     (clean_pause, root, tracker, url), (resume_download, root, tracker, src, path),
                     (seed_only, root, tracker, path, url),
                     (timed_seed, root, path), (mixed, root, tracker, src, path, url)]
            for test, *args in cases:
                if not sys.argv[3:] or test.__name__ in sys.argv[3:]:
                    test(*args)
        finally:
            tracker.shutdown()
