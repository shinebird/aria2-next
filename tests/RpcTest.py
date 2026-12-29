"""Exercise the public RPC transports and download lifecycle against loopback."""
import base64
import shutil
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import xmlrpc.client

EXE = Path(sys.argv[1]).resolve()
DATA = bytes(range(256)) * 16384
RESUME_OFFSETS = []


class Origin(http.server.BaseHTTPRequestHandler):
    def chunked(self, body):
        self.protocol_version = "HTTP/1.1"
        self.send_response(200)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        if not body:
            return
        try:
            if self.path == "/chunked-truncated":
                self.wfile.write(b"8\r\nshort")
                return
            if self.path == "/chunked-invalid":
                self.wfile.write(b"invalid\r\n")
                return
            if self.path != "/chunked-empty":
                for chunk in (DATA[:7], DATA[7:131072], DATA[131072:131079]):
                    self.wfile.write(f"{len(chunk):x};part=test\r\n".encode())
                    time.sleep(.005)  # Give the parser a chunk header without body bytes.
                    self.wfile.write(chunk + b"\r\n")
            self.wfile.write(b"0\r\nX-Test: done\r\n\r\n")
        except (ConnectionError, ssl.SSLError):
            pass  # The probe can close immediately after the response headers.

    def serve(self, body):
        if self.path == "/missing":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/short":
            self.send_response(200)
            self.send_header("Content-Length", "8192")
            self.send_header("Connection", "close")
            self.end_headers()
            if body:
                self.wfile.write(DATA[:4096])
            return
        if self.path == "/to-https":
            self.send_response(302)
            self.send_header("Location", self.server.https_target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/chunked"):
            return self.chunked(body)
        start, end = 0, len(DATA) - 1
        partial = self.headers.get("Range")
        if partial:
            low, high = partial.removeprefix("bytes=").split("-")
            start = int(low)
            if high:
                end = int(high)
        self.send_response(206 if partial else 200)
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("Accept-Ranges", "bytes")
        if self.path in ("/hold/original", "/replacement"):
            self.send_header("ETag", '"same-payload"')
        if partial:
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(DATA)}")
        self.end_headers()
        if body:
            if self.path in ("/slow", "/replacement", "/no-etag-repl"):
                RESUME_OFFSETS.append(start)
            try:
                if self.path.startswith("/hold/"):
                    # Keep the only slot occupied until the client pauses this transfer.
                    self.wfile.write(DATA[start:min(start + 262144, end + 1)])
                    self.connection.settimeout(20)
                    self.connection.recv(1)
                    return
                for offset in range(start, end + 1, 32768):
                    self.wfile.write(DATA[offset:min(offset + 32768, end + 1)])
                    if self.path in ("/slow", "/peer"):
                        time.sleep(.025 if self.path == "/peer" else .012)
            except (ConnectionError, TimeoutError):
                pass

    def do_GET(self): self.serve(True)
    def do_HEAD(self): self.serve(False)
    def log_message(self, *args): pass


def until(f):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        value = f()
        if value:
            return value
        time.sleep(.04)
    raise AssertionError("Timed out waiting for " + str(f))


def saved_gids(root):
    lines = (root / "session.txt").read_text().splitlines()
    return [line.strip().removeprefix("gid=") for line in lines if line.strip().startswith("gid=")]


def waiting_order(call, origin, root):
    def add(name, paused=False, position=None):
        opts = {"out": name, "pause": "true" if paused else "false", "split": "1"}
        pos = [] if position is None else [position]
        return call("addUri", [origin + "/hold/" + name], opts, *pos)

    def waiting(offset=0, count=10):
        return [row["gid"] for row in call("tellWaiting", offset, count, ["gid"])]

    def downloading(gid):
        rows = call("tellActive", ["gid", "completedLength"])
        return len(rows) == 1 and rows[0]["gid"] == gid and int(rows[0]["completedLength"]) > 0

    x = add("x")
    until(lambda: downloading(x))
    a, b, c, d = add("a", True), add("b"), add("c", True), add("d")
    assert waiting() == [a, b, c, d]
    e = add("e", True, 1)
    assert waiting() == [a, e, b, c, d]
    assert call("changePosition", c, 0, "POS_SET") == 0
    assert call("changePosition", b, 0, "POS_END") == 4
    assert call("changePosition", a, 1, "POS_CUR") == 2
    assert waiting() == [c, e, a, d, b]
    assert waiting(-1, 3) == [b, d, a]
    assert call("pause", d) == d
    assert call("unpause", d) == d
    assert call("unpause", a) == a
    assert waiting() == [c, e, a, d, b]
    assert call("saveSession") == "OK"
    assert saved_gids(root) == [x, c, e, a, d, b]

    # Skip C and E without moving them. The active task comes back at the front.
    assert call("pause", x) == x
    until(lambda: downloading(a))
    assert waiting() == [x, c, e, d, b]
    assert call("pauseAll") == "OK"
    until(lambda: not call("tellActive", ["gid"]))
    assert waiting() == [a, x, c, e, d, b]
    assert all(row["status"] == "paused" for row in call("tellWaiting", 0, 10, ["status"]))
    assert call("shutdown") == "OK"
    return [a, x, c, e, d, b]


class CancelOrigin(Origin):
    def handle(self):
        try:
            super().handle()
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            # A pause or removal may close the socket before the headers arrive.
            pass


def cancel_during_setup(call, origin, root):
    def add(name):
        opts = {"out": name, "pause": "true", "split": "1", "max-tries": "1"}
        return call("addUri", [origin + "/hold/" + name], opts)

    def active():
        return {row["gid"] for row in call("tellActive", ["gid"])}

    # Cancel as soon as the scheduler assigns the slots, including during file setup.
    first = [add(name) for name in "xyz"]
    for _ in range(8):
        assert call("unpauseAll") == "OK"
        until(lambda: active() == set(first))
        assert call("pauseAll") == "OK"
        until(lambda: not active())
        rows = call("tellWaiting", 0, 4, ["gid", "status"])
        assert len(rows) == 3 and all(row["status"] == "paused" for row in rows)
        paused = [row["gid"] for row in rows]
        assert set(paused) == set(first)
        assert call("saveSession") == "OK"
        assert saved_gids(root) == paused

    last = [add(name) for name in "abc"]
    assert call("unpauseAll") == "OK"
    until(lambda: active() == set(first))
    for gid in first:
        assert call("remove", gid) == gid
    until(lambda: active() == set(last))
    assert all(call("tellStatus", gid, ["status"])["status"] == "removed" for gid in first)
    assert call("shutdown") == "OK"
    return last


def change_sources(call, origin, root, restore):
    original, replacement = origin + "/hold/original", origin + "/replacement"
    a, b, c, d = [origin + "/" + name for name in ("a", "b", "c", "d")]
    fast = origin + "/fast"

    def check(gid, expected):
        rows = [{"uri": url, "status": "waiting"} for url in expected]
        assert call("getUris", gid) == rows
        assert call("getFiles", gid)[0]["uris"] == rows
        assert call("tellStatus", gid, ["files"])["files"][0]["uris"] == rows

    def waiting():
        return [row["gid"] for row in call("tellWaiting", 0, 10, ["gid"])]

    if restore:
        partial, queued = saved_gids(root)
        until(lambda: waiting() == [partial, queued])
        check(partial, [replacement])
        check(queued, [fast, b])
        for gid in (partial, queued):
            assert call("unpause", gid) == gid
            until(lambda: call("tellStatus", gid, ["status"])["status"] == "complete")
            call("changeUri", gid, 1, [], [a], error=True)
        assert RESUME_OFFSETS == [262144], RESUME_OFFSETS
        assert (root / "partial").read_bytes() == (root / "queued").read_bytes() == DATA
        assert call("shutdown") == "OK"
        return

    # Hold the sole slot open while editing another task in the waiting queue.
    partial = call("addUri", [original], {"out": "partial", "split": "1"})
    until(lambda: call("tellStatus", partial, ["completedLength"])["completedLength"] == "262144")
    call("changeUri", partial, 1, [original], [replacement], error=True)
    assert call("getUris", partial) == [{"uri": original, "status": "used"}]
    queued = call("addUri", [a, b, a], {"out": "queued", "split": "1"})
    check(queued, [a, b, a])
    assert call("changeUri", queued, 1, [a], [c, d], 1) == [1, 2]
    check(queued, [b, c, d, a])
    assert call("pause", queued) == queued
    for args in ((0, [b], []), (2, [b], []), (1, [b], [a], -1), (1, [b], "bad")):
        call("changeUri", queued, *args, error=True)
    check(queued, [b, c, d, a])
    assert call("changeUri", queued, 1, [a, b, b, d, c], []) == [4, 0]
    check(queued, [])
    assert call("saveSession") == "OK"
    assert saved_gids(root) == [partial]
    assert call("changeUri", queued, 1, [], ["bad", b, "file:///unused"]) == [0, 1]
    assert call("changeUri", queued, 1, [], [c, c], 99) == [0, 2]
    check(queued, [b, c, c])
    assert call("changeUri", queued, 1, [c, c], [fast], 0) == [2, 1]
    assert call("pause", partial) == partial
    until(lambda: call("tellStatus", partial, ["status"])["status"] == "paused")
    check(partial, [original])
    assert call("changeUri", partial, 1, [original], [replacement]) == [1, 1]
    assert waiting() == [partial, queued]
    assert call("saveSession") == "OK"
    lines = (root / "session.txt").read_text().splitlines()
    assert [line for line in lines if line and not line[0].isspace()] == [replacement, fast + "\t" + b]
    assert call("shutdown") == "OK"
    return [partial, queued]


def relocate_and_uri_sync(call, post, request, origin, root):
    def wait_state(gid, expected):
        until(lambda: call("tellStatus", gid, ["status"])["status"] == expected)

    # 1) Active task must reject relocate; paused task auto-moves file & resumes from 262144.
    RESUME_OFFSETS.clear()
    gid = call("addUri", [origin + "/hold/no-etag"], {"out": "move-src.bin", "split": "1"})
    until(lambda: call("tellStatus", gid, ["completedLength"])["completedLength"] == "262144")
    active_err = post(request("aria2next.relocate", "token:test", gid, {"out": "nope.bin"}))
    assert "error" in active_err, active_err

    assert call("pause", gid) == gid
    wait_state(gid, "paused")

    moved_dir = root / "moved"
    moved_file = moved_dir / "move-dst.bin"
    reloc = post(request("aria2next.relocate", "token:test", gid,
                         {"dir": str(moved_dir), "out": "move-dst.bin"}))
    assert reloc.get("result") == "OK", reloc
    assert not (root / "move-src.bin").exists() and moved_file.exists()

    # Conflict check: destination exists while source is missing is OK (manual move),
    # whereas both existing must fail without overwriting either file.
    conflict_dir = root / "conflict"
    conflict_dir.mkdir(exist_ok=True)
    conflict_file = conflict_dir / "dup.bin"
    conflict_file.write_bytes(b"keep-me")
    conflict_err = post(request("aria2next.relocate", "token:test", gid,
                                {"dir": str(conflict_dir), "out": "dup.bin"}))
    assert "error" in conflict_err, conflict_err
    assert conflict_file.read_bytes() == b"keep-me" and moved_file.exists()

    # Manual move: move partial file externally, then relocate records new location.
    manual_dir = root / "manual"
    manual_dir.mkdir(exist_ok=True)
    manual_file = manual_dir / "manual.bin"
    shutil.move(str(moved_file), str(manual_file))
    reloc_manual = post(request("aria2next.relocate", "token:test", gid,
                                {"dir": str(manual_dir), "out": "manual.bin"}))
    assert reloc_manual.get("result") == "OK", reloc_manual

    # Replace URL with a different URI that sends NO strong ETag -> must still resume at 262144.
    assert call("changeUri", gid, 1, [origin + "/hold/no-etag"],
                [origin + "/no-etag-repl"]) == [1, 1]
    assert call("unpause", gid) == gid
    wait_state(gid, "complete")
    assert RESUME_OFFSETS == [262144], RESUME_OFFSETS
    assert manual_file.read_bytes() == DATA
    assert call("shutdown") == "OK"


def webui_check(call, port, root):
    def http_get(path, method="GET", headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, headers=headers or {})
            resp = conn.getresponse()
            body = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
        finally:
            conn.close()

    status, headers, _ = http_get("/")
    assert status == 302 and headers.get("location") == "/ui/", (status, headers)

    status, headers, body = http_get("/ui/")
    assert status == 200, status
    assert "text/html" in headers.get("content-type", ""), headers
    assert "content-security-policy" in headers, headers
    etag = headers.get("etag")
    assert etag, headers
    assert b"<div id=\"app\">" in body, body[:200]

    status_304, _, body_304 = http_get("/ui/", headers={"If-None-Match": etag})
    assert status_304 == 304 and not body_304, (status_304, body_304)

    status_head, head_headers, head_body = http_get("/ui/", method="HEAD")
    assert status_head == 200 and not head_body and int(head_headers.get("content-length", "0")) > 0

    status_trav, _, _ = http_get("/ui/../secret")
    assert status_trav == 404, status_trav

    assert call("shutdown") == "OK"


def gid_prefixes(call, origin):
    prefix = "0abcdef12345678"
    first, second = prefix + "a", prefix + "b"
    url = origin + "/fast"

    def add(gid):
        assert call("addUri", [url], {"gid": gid, "out": gid, "pause": "true"}) == gid

    add(first)
    for length in range(1, 17):
        assert call("tellStatus", first[:length].upper(), ["gid"]) == {"gid": first}
    for invalid in ("", "0x1", "abcg", first + "0"):
        assert call("tellStatus", invalid, error=True)["message"] == "Invalid GID"
    assert call("tellStatus", "f", error=True)["message"] == "GID not found"
    for method in ("getFiles", "getOption", "getUris"):
        call(method, "", error=True)
    call("addUri", [url], {"gid": prefix, "pause": "true"}, error=True)
    assert call("getFiles", "0Ab") == call("getFiles", first)
    assert call("changeOption", "0Ab", {"user-agent": "local"}) == "OK"
    assert call("changeGlobalOption", {"user-agent": "global"}) == "OK"
    assert call("getOption", prefix)["user-agent"] == "local"
    assert call("getGlobalOption")["user-agent"] == "global"

    # A visible stopped result still shares the prefix with the paused task.
    assert call("unpause", "0") == first
    until(lambda: call("tellStatus", prefix, ["status"])["status"] == "complete")
    add(second)
    for method, args in (("tellStatus", []), ("changeUri", [1, [url], []]),
                         ("removeDownloadResult", []), ("remove", [])):
        assert call(method, prefix, *args, error=True)["message"] == "Ambiguous GID"
    assert call("tellStatus", first, ["status"]) == {"status": "complete"}
    assert call("tellStatus", second, ["status"]) == {"status": "paused"}
    assert call("getUris", second) == [{"uri": url, "status": "waiting"}]
    assert call("removeDownloadResult", first) == "OK"
    assert call("tellStatus", prefix, ["gid"]) == {"gid": second}
    assert call("changeUri", prefix, 1, [url], [origin + "/slow"]) == [1, 1]
    assert call("getUris", second)[0]["uri"] == origin + "/slow"
    assert call("remove", prefix) == second
    assert call("removeDownloadResult", prefix) == "OK"
    assert call("shutdown") == "OK"


def stopped_order(call, origin):
    def stopped(offset, count):
        return [row["gid"] for row in call("tellStopped", offset, count, ["gid"])]

    def finish(gid):
        def complete():
            result = call("tellStatus", gid, ["status", "errorCode"])
            assert result["status"] != "error", (gid, result)
            return result["status"] == "complete"

        assert call("unpause", gid) == gid
        until(complete)

    # Release one task at a time so completion order is independent of network timing.
    a, b, c, d = [call("addUri", [origin + "/fast"], {"pause": "true", "out": name})
                  for name in ("a", "b", "c", "d")]
    for gid in (c, a, d):
        finish(gid)
    visible = stopped(0, 10)
    assert visible == [c, a, d], (visible, [c, a, d])

    # The fourth completion evicts C. Both pagination directions use the same history.
    finish(b)
    assert stopped(0, 10) == [a, d, b]
    assert stopped(-1, 2) == [b, d]
    assert stopped(1, 2) == [d, b]
    assert stopped(-2, 3) == [d, a]
    assert stopped(3, 1) == stopped(-4, 1) == stopped(0, 0) == []
    assert call("removeDownloadResult", d) == "OK"
    assert stopped(0, 10) == [a, b]
    assert call("purgeDownloadResult") == "OK"
    assert stopped(-1, 1) == []
    stat = call("getGlobalStat")
    assert (stat["numStopped"], stat["numStoppedTotal"]) == ("0", "4"), stat
    assert call("shutdown") == "OK"


def shutdown_after_errors(call, origin, case, root):
    def failed(gid, code):
        until(lambda: call("tellStatus", gid, ["status"])["status"] in ("complete", "error"))
        result = call("tellStatus", gid, ["status", "errorCode"])
        assert result == {"status": "error", "errorCode": str(code)}, result

    options = {"max-tries": "1", "split": "1"}
    if case == "zero":
        failed_gid = call("addUri", [origin + "/short"], options)
        until(lambda: call("getGlobalStat")["numStoppedTotal"] == "1")
        assert call("tellStopped", 0, 10) == []
        assert call("saveSession") == "OK"
        assert saved_gids(root) == [failed_gid]
        # The archived task cannot be queried, but its GID must stay unique on reload.
        assert call("tellStatus", failed_gid, error=True)["message"] == "GID not found"
        duplicate = call("addUri", [origin + "/unused"], {"gid": failed_gid}, error=True)
        assert "duplicate" in duplicate["message"].lower(), duplicate

        # Removing a paused task finishes it synchronously, without a download job.
        assert call("changeGlobalOption", {"max-download-result": "1"}) == "OK"
        for _ in range(2):
            removed = call("addUri", [origin + "/unused"], {"pause": "true"})
            assert call("remove", removed) == removed
            assert call("tellStopped", 0, 10, ["gid"]) == [{"gid": removed}]
        stat = call("getGlobalStat")
        assert (stat["numStopped"], stat["numStoppedTotal"]) == ("1", "3"), stat
        assert call("removeDownloadResult", removed) == "OK"
        assert call("tellStopped", 0, 10) == []
        assert call("shutdown") == "OK"
        return [failed_gid]

    # Fail in reverse submission order, independently of request timing.
    first = call("addUri", [origin + "/missing"], {**options, "pause": "true"})
    second = call("addUri", [origin + "/short"], options)
    failed(second, 1)
    assert call("unpause", first) == first
    failed(first, 3)
    expected = None
    if case == "drop":
        assert call("removeDownloadResult", first) == "OK"
    elif case in ("purge", "evict", "archive"):
        if case != "purge":
            # Purge only the result still present after automatic eviction.
            visible = call("tellStopped", 0, 2, ["gid"])
            assert visible == [{"gid": first}], (case, visible)
            stat = call("getGlobalStat")
            assert (stat["numStopped"], stat["numStoppedTotal"]) == ("1", "2"), stat
        assert call("purgeDownloadResult") == "OK"
        assert call("tellStopped", 0, 2) == []
        expected = [second] if case == "archive" else []
        assert call("saveSession") == "OK"
        assert saved_gids(root) == expected
    assert call("forceShutdown" if case == "drop" else "shutdown") == "OK"
    return expected


def exercise(root, port, origin, tls, redirect, exit_case):
    def post(request):
        c = (http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=tls) if tls
             else http.client.HTTPConnection("127.0.0.1", port, timeout=5))
        try:
            c.request("POST", "/jsonrpc", json.dumps(request))
            return json.loads(c.getresponse().read())
        finally:
            c.close()

    def request(method, *params):
        return {"jsonrpc":"2.0", "id":"test", "method":method, "params":list(params)}

    def call(name, *params, error=False):
        reply = post(request("aria2." + name, "token:test", *params))
        assert ("error" in reply) == error, (name, reply)
        return reply["error" if error else "result"]

    def ready():
        try:
            return call("getVersion")
        except OSError:
            return False

    until(ready)
    if exit_case == "webui":
        return webui_check(call, port, root)
    if exit_case == "relocate":
        return relocate_and_uri_sync(call, post, request, origin, root)
    if exit_case == "sources" or exit_case == "restore-sources":
        return change_sources(call, origin, root, exit_case == "restore-sources")
    if exit_case == "cancel":
        return cancel_during_setup(call, origin, root)
    if exit_case == "waiting":
        return waiting_order(call, origin, root)
    if exit_case == "prefixes":
        return gid_prefixes(call, origin)
    if exit_case == "order":
        return stopped_order(call, origin)
    if exit_case:
        return shutdown_after_errors(call, origin, exit_case, root)
    assert "error" in post(request("aria2.getVersion"))
    batch = post([request("system.listMethods"), request("aria2.getSessionInfo","token:test")])
    assert "aria2.addUri" in batch[0]["result"] and batch[1]["result"]["sessionId"]
    assert "aria2.changeUri" in batch[0]["result"]
    assert "aria2.getServers" in batch[0]["result"]
    assert "aria2next.relocate" in batch[0]["result"]
    assert "aria2next.getSeedPressure" in batch[0]["result"]
    assert "aria2next.listOptions" in batch[0]["result"]
    assert "error" in post(request("aria2next.listOptions"))
    opt_meta_res = post(request("aria2next.listOptions", "token:test"))
    opt_meta = opt_meta_res.get("result")
    assert isinstance(opt_meta, list) and len(opt_meta) > 100, opt_meta_res
    opt_by_name = {item["name"]: item for item in opt_meta}
    for excluded in ("rpc-secret", "rpc-user", "rpc-passwd", "version", "help"):
        assert excluded not in opt_by_name, excluded
    for required in ("dir", "split", "enable-http2", "enable-http3", "disk-cache",
                     "http-passwd", "header"):
        assert required in opt_by_name, required
    assert opt_by_name["split"]["validator"] == "integer"
    assert opt_by_name["split"]["mutableGlobal"] is True
    assert opt_by_name["disk-cache"]["mutableGlobal"] is False
    assert opt_by_name["http-passwd"]["writeOnly"] is True
    assert opt_by_name["http-passwd"]["sensitive"] is True
    assert opt_by_name["header"]["cumulative"] is True
    sp_res = post(request("aria2next.getSeedPressure", "token:test"))
    sp = sp_res.get("result")
    assert isinstance(sp, dict), sp_res
    assert isinstance(sp.get("enabled"), bool) and isinstance(sp.get("sampled"), bool), sp
    assert sp.get("level") in ("normal", "soft", "critical"), sp
    for key in ("timeWaitCount", "nonpagedUsedBytes", "nonpagedLimitBytes",
                "availPhysBytes", "totalPhysBytes"):
        assert isinstance(sp.get(key), str), (key, sp)
    if "bt-seed-max-time-wait" in call("getGlobalOption"):
        assert call("changeGlobalOption", {"bt-seed-max-time-wait": "9000"}) == "OK"
        assert call("getGlobalOption")["bt-seed-max-time-wait"] == "9000"
    conn_disabled = (
        http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=5)
        if tls
        else http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    )
    try:
        conn_disabled.request("GET", "/ui/")
        resp_disabled = conn_disabled.getresponse()
        resp_disabled.read()
        assert resp_disabled.status == 404, resp_disabled.status
    finally:
        conn_disabled.close()
    call("getServers", "0000000000000001", error=True)
    paused_srv = call("addUri", [origin + "/unused"], {"pause": "true"})
    assert call("getServers", paused_srv) == []
    assert call("remove", paused_srv) == paused_srv
    assert call("removeDownloadResult", paused_srv) == "OK"
    bt = "BitTorrent" in call("getVersion")["enabledFeatures"]
    assert ("aria2.getUpnpStatus" in batch[0]["result"]) == bt
    assert ("bt-enable-upnp" in call("getGlobalOption")) == bt
    if bt:
        assert "error" in post(request("aria2.getUpnpStatus"))
        assert call("getUpnpStatus") == {"enabled": False, "mappings": []}
        assert call("changeGlobalOption", {
            "bt-super-seeding": "true",
            "bt-enable-peer-priority": "false",
            "bt-enable-smart-ban": "false",
            "bt-enable-fast-ext": "false",
            "bt-enable-tit-for-tat": "false",
            "bt-sequential-download": "true",
            "bt-enable-endgame": "false",
            "bt-max-global-unchoked": "8",
            "bt-ip-filter": "192.0.2.0/24",
            "bt-seed-cache-size": "8M",
            "bt-seed-choking-algorithm": "anti_leech",
            "bt-enable-holepunch": "false",
        }) == "OK"
        bt_opts = call("getGlobalOption")
        assert bt_opts["bt-super-seeding"] == "true", bt_opts.get("bt-super-seeding")
        assert bt_opts["bt-enable-peer-priority"] == "false", bt_opts.get("bt-enable-peer-priority")
        assert bt_opts["bt-enable-smart-ban"] == "false", bt_opts.get("bt-enable-smart-ban")
        assert bt_opts["bt-enable-fast-ext"] == "false", bt_opts.get("bt-enable-fast-ext")
        assert bt_opts["bt-enable-tit-for-tat"] == "false", bt_opts.get("bt-enable-tit-for-tat")
        assert bt_opts["bt-sequential-download"] == "true", bt_opts.get("bt-sequential-download")
        assert bt_opts["bt-enable-endgame"] == "false", bt_opts.get("bt-enable-endgame")
        assert bt_opts["bt-max-global-unchoked"] == "8", bt_opts.get("bt-max-global-unchoked")
        assert bt_opts["bt-ip-filter"] == "192.0.2.0/24", bt_opts.get("bt-ip-filter")
        assert bt_opts["bt-seed-cache-size"] in ("8M", "8388608"), bt_opts.get("bt-seed-cache-size")
        assert bt_opts["bt-seed-choking-algorithm"] == "anti_leech", bt_opts.get("bt-seed-choking-algorithm")
        assert bt_opts["bt-enable-holepunch"] == "false", bt_opts.get("bt-enable-holepunch")
        assert "bt-dht-enforce-bep42" in bt_opts
        call("changeGlobalOption", {"bt-dht-enforce-bep42": "true"}, error=True)
        methods = post(request("system.listMethods"))["result"]
        for m in ("aria2next.addTracker", "aria2next.removeTracker", "aria2next.createTorrent"):
            assert m in methods, f"Missing RPC method {m}"
        with tempfile.TemporaryDirectory() as ct_tmp:
            ct_dir = Path(ct_tmp)
            ct_src = ct_dir / "rpc_ct_src.bin"
            ct_out = ct_dir / "rpc_ct_out.torrent"
            ct_src.write_bytes(b"A" * 20000)
            ct_res = post(request("aria2next.createTorrent", "token:test", {
                "path": str(ct_src),
                "output": str(ct_out),
                "trackers": ["http://127.0.0.1:8080/announce"],
                "private": True,
            }))["result"]
            assert ct_out.exists() and len(ct_res["infoHash"]) == 40, ct_res
            assert ct_res["totalLength"] == "20000", ct_res
        assert call("changeGlobalOption", {
            "bt-super-seeding": "false",
            "bt-enable-peer-priority": "true",
            "bt-enable-smart-ban": "true",
            "bt-enable-fast-ext": "true",
            "bt-enable-tit-for-tat": "true",
            "bt-sequential-download": "false",
            "bt-enable-endgame": "true",
            "bt-max-global-unchoked": "16",
            "bt-ip-filter": "",
            "bt-seed-cache-size": "16M",
            "bt-seed-choking-algorithm": "round_robin",
            "bt-enable-holepunch": "true",
        }) == "OK"
    else:
        call("getUpnpStatus", error=True)
    call("changeGlobalOption", {"bt-enable-upnp": "true"}, error=True)
    scheme = "https" if tls else "http"
    xml = xmlrpc.client.ServerProxy(f"{scheme}://127.0.0.1:{port}/rpc", context=tls)
    assert xml.aria2.getSessionInfo("token:test") == batch[1]["result"]
    manifest = f'<metalink xmlns="urn:ietf:params:xml:ns:metalink"><file name="rpc-result"><url>{origin}/fast</url></file></metalink>'.encode()
    for ids in (xml.aria2.addMetalink("token:test", xmlrpc.client.Binary(manifest), {"pause":"true"}),
                call("addMetalink", base64.b64encode(manifest).decode(), {"pause":"true"})):
        assert len(ids) == 1 and call("tellStatus", ids[0])["status"] == "paused"
        assert Path(call("getFiles", ids[0])[0]["path"]).name == "rpc-result"
        call("remove", ids[0])
    nested = [{"methodName":"aria2.getVersion","params":[]},
              {"methodName":"aria2.getVersion","params":["token:test"]}]
    multicall = xml.system.multicall(nested)
    assert "faultCode" in multicall[0] and multicall[1][0]["product"] == "aria2-next"

    peer = call("addUri", [origin+"/peer"], {"out":"peer","split":"1"})
    until(lambda: int(call("tellStatus", peer)["completedLength"]) > 0)
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    with (tls.wrap_socket(raw, server_hostname="127.0.0.1") if tls else raw) as sock:
        key = base64.b64encode(os.urandom(16)).decode()
        sock.sendall((f"GET /jsonrpc HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                      f"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n").encode())
        stream = sock.makefile("rb")
        assert b"101 " in stream.readline()
        while stream.readline().strip():
            pass
        slow = call("addUri", [origin+"/slow"], {"out":"slow","split":"1"})
        while True:
            first, size = stream.read(2)
            assert first == 129 and size < 126
            event = json.loads(stream.read(size))
            if event["params"][0]["gid"] == slow:
                assert event["method"] == "aria2.onDownloadStart"
                break
        stream.close()

    def status(gid):
        return call("tellStatus", gid, ["status", "completedLength"])
    until(lambda: int(status(slow)["completedLength"]) >= 65536)
    fast = call("addUri", [origin+"/fast"], {"out":"fast"})
    assert call("pause", slow) == slow
    until(lambda: status(slow)["status"] == "paused")
    until(lambda: status(fast)["status"] == "complete")
    assert call("unpause", slow) == slow
    until(lambda: status(slow)["status"] == "complete")
    assert (root/"slow").read_bytes() == DATA == (root/"fast").read_bytes()
    until(lambda: status(peer)["status"] == "complete")
    assert (root/"peer").read_bytes() == DATA
    assert max(RESUME_OFFSETS) > 0

    # Changing global defaults must not rewrite the options of existing tasks.
    original = call("getOption", fast)
    assert original["out"] == "fast" and original["gid"] == fast
    assert call("changeGlobalOption", {"user-agent": "new-default"}) == "OK"
    first = call("addUri", [origin + "/fast"], {"out": "first", "pause": "true"})
    second = call("addUri", [origin + "/fast"], {"out": "second", "pause": "true"})
    assert xml.aria2.changeUri("token:test", second, 1, [], [origin + "/slow"], 0) == [0, 1]
    assert call("changeOption", first, {"user-agent": "local"}) == "OK"
    assert call("changeGlobalOption", {"user-agent": "next-default"}) == "OK"
    assert call("getOption", first)["user-agent"] == "local"
    assert call("getOption", second)["user-agent"] == "new-default"
    assert call("getOption", fast) == original
    for queued in (first, second):
        call("remove", queued)
        call("removeDownloadResult", queued)
    assert any(row["gid"] == fast for row in call("tellStopped", 0, 100))
    assert Path(call("getFiles", fast)[0]["path"]).name == "fast"
    assert call("getUris", fast)[0]["uri"] == origin + "/fast"
    if redirect:
        # A new task must re-read its custom CA even after a successful handshake.
        ca = root / "ca.pem"
        trusted = ca.read_bytes()
        for name, pem, expected in (("via-http", trusted, "complete"),
                                    ("bad-ca", b"invalid PEM", "error"),
                                    ("restored-ca", trusted, "complete")):
            ca.write_bytes(pem)
            gid = call("addUri", [redirect], {"out": name, "max-tries": "1"})
            until(lambda: status(gid)["status"] in ("complete", "error"))
            assert status(gid)["status"] == expected, (name, call("tellStatus", gid))
            if expected == "complete":
                assert (root / name).read_bytes() == DATA
            call("removeDownloadResult", gid)
    for name, expected in (("chunked", DATA[:131079]), ("chunked-empty", b""),
                           ("chunked-truncated", None), ("chunked-invalid", None)):
        gid = call("addUri", [origin + "/" + name], {"out": name, "max-tries": "1"})
        until(lambda: status(gid)["status"] in ("complete", "error"))
        result = status(gid)
        if expected is None:
            assert result["status"] == "error", (name, result)
        else:
            assert result["status"] == "complete", (name, result)
            assert int(result["completedLength"]) == len(expected), (name, result)
            assert (root / name).read_bytes() == expected
        call("removeDownloadResult", gid)
    paused = call("addUri", [origin+"/unused"], {"pause":"true"})
    assert call("saveSession") == "OK"
    session = (root/"session.txt").read_text()
    assert paused in session and "pause=true" in session
    call("remove",paused)
    assert status(paused)["status"] == "removed"
    call("removeDownloadResult",paused)
    assert "error" in post(request("aria2.tellStatus","token:test",paused))
    assert call("purgeDownloadResult") == "OK"
    until(lambda: call("getGlobalStat")["numStopped"] == "0")
    assert "error" in post(request("aria2.getOption", "token:test", fast))
    assert call("shutdown") == "OK"


def run(root, origin, tls=None, extra=(), redirect=None, exit_case=None, expected_exit=0):
    RESUME_OFFSETS.clear()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    proc = subprocess.Popen([str(EXE), "--no-conf", "--enable-rpc", "--rpc-secret=test",
        f"--rpc-listen-port={port}", "--resume-db=resume.db", "--dir=.", "--no-proxy=127.0.0.1",
        "--io-threads=2", "--disk-cache=0", "--file-allocation=none", "--save-session=session.txt",
        "--quiet", *extra], cwd=root)
    try:
        session = exercise(root, port, origin, tls, redirect, exit_case)
        code = proc.wait(8)
        assert code == expected_exit, (exit_case, code, expected_exit)
        if session is not None:
            assert saved_gids(root) == session, (exit_case, saved_gids(root), session)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_conf_persistence(root):
    conf_dir = Path(root) / "conf-persist"
    conf_dir.mkdir()
    conf_file = conf_dir / "custom.conf"
    conf_file.write_text("# keep this comment\n\nmax-overall-download-limit=1M\n", encoding="utf-8")

    def launch_and_call(extra_args, calls):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        proc = subprocess.Popen(
            [str(EXE), "--enable-rpc", "--rpc-secret=test", f"--rpc-listen-port={port}",
             "--resume-db=resume.db", "--dir=.", "--quiet", *extra_args],
            cwd=conf_dir,
        )
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                        break
                except OSError:
                    if time.monotonic() > deadline:
                        raise TimeoutError("RPC server did not start")
                    time.sleep(0.05)

            def rpc_call(method, *params):
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": f"aria2.{method}",
                                   "params": ["token:test", *params]}).encode()
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("POST", "/jsonrpc", body, {"Content-Type": "application/json"})
                    resp = json.loads(conn.getresponse().read())
                finally:
                    conn.close()
                assert "error" not in resp, resp
                return resp["result"]

            results = [fn(rpc_call) for fn in calls]
            assert rpc_call("shutdown") == "OK"
            assert proc.wait(8) == 0
            return results
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    # Persist updates to explicit --conf-path while preserving comments.
    launch_and_call(
        [f"--conf-path={conf_file}"],
        [
            lambda c: c("changeGlobalOption", {
                "max-overall-download-limit": "3M",
                "max-overall-upload-limit": "512K",
            })
        ],
    )
    saved_text = conf_file.read_text(encoding="utf-8")
    assert "# keep this comment" in saved_text, saved_text
    assert "max-overall-download-limit=3M" in saved_text, saved_text
    assert "max-overall-upload-limit=512K" in saved_text, saved_text

    # Restart and confirm values were loaded back from custom.conf.
    [reloaded] = launch_and_call([f"--conf-path={conf_file}"], [lambda c: c("getGlobalOption")])
    assert reloaded["max-overall-download-limit"] == str(3 * 1024 * 1024), reloaded["max-overall-download-limit"]
    assert reloaded["max-overall-upload-limit"] == str(512 * 1024), reloaded["max-overall-upload-limit"]

    # --no-conf must skip writing to config file.
    before = saved_text
    launch_and_call(
        ["--no-conf", f"--conf-path={conf_file}"],
        [lambda c: c("changeGlobalOption", {"max-overall-upload-limit": "256K"})],
    )
    assert conf_file.read_text(encoding="utf-8") == before


with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(("127.0.0.1", 0), CancelOrigin) as server:
    test_conf_persistence(tmp)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        run(Path(tmp), f"http://127.0.0.1:{server.server_port}", exit_case="cancel",
            extra=["-j3", "--io-threads=3", "--blocking-threads=1"], expected_exit=7)
    finally:
        server.shutdown()


with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{server.server_port}"
    try:
        sources = Path(tmp) / "sources"
        sources.mkdir()
        run(sources, origin, extra=["-j1"], exit_case="sources", expected_exit=7)
        run(sources, origin, extra=["-j1", "-i", "session.txt"], exit_case="restore-sources")
        reloc_dir = Path(tmp) / "relocate"
        reloc_dir.mkdir()
        run(reloc_dir, origin, extra=["-j1", "--disk-cache=0", "--auto-save-interval=1"],
            exit_case="relocate")
        webui_dir = Path(tmp) / "webui"
        webui_dir.mkdir()
        run(webui_dir, origin, extra=["--enable-webui=true"], exit_case="webui")
        for case, expected, extra in (
                ("prefixes", 0, []),
                ("waiting", 7, ["-j1"]),
                ("order", 0, ["--max-download-result=3"]),
                ("retain", 3, []), ("drop", 1, []), ("purge", 0, []),
                ("evict", 1, ["--max-download-result=1", "--keep-unfinished-download-result=false"]),
                ("archive", 1, ["--max-download-result=1"]),
                ("zero", 1, ["--max-download-result=0"])):
            folder = Path(tmp) / case
            folder.mkdir()
            run(folder, origin, extra=extra, exit_case=case, expected_exit=expected)
        # A missing TLS-only file must not prevent a plain HTTP download.
        run(Path(tmp), origin, extra=["--ca-certificate=missing-ca.pem"])
        openssl = shutil.which("openssl")
        if openssl:
            secure = Path(tmp)/"secure"
            secure.mkdir()
            cert, key = secure/"cert.pem", secure/"key.pem"
            subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", str(key), "-out", str(cert)], check=True, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, env={**os.environ, "OPENSSL_CONF": os.devnull})
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as https:
                https.socket = context.wrap_socket(https.socket, server_side=True)
                threading.Thread(target=https.serve_forever, daemon=True).start()
                try:
                    server.https_target = f"https://127.0.0.1:{https.server_port}/fast"
                    ca = secure / "ca.pem"
                    shutil.copyfile(cert, ca)
                    run(secure, f"https://127.0.0.1:{https.server_port}",
                        ssl.create_default_context(cafile=str(cert)),
                        ["--rpc-secure", f"--rpc-certificate={cert}", f"--rpc-private-key={key}",
                         f"--ca-certificate={ca}"], redirect=origin + "/to-https")
                finally:
                    https.shutdown()
    finally:
        server.shutdown()
