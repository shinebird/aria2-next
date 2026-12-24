"""Local BitTorrent interop. Only loopback peers and a private test tracker."""
import base64
from contextlib import contextmanager
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from TorrentTest import encode

EXE, ARIA = (Path(arg).resolve() for arg in sys.argv[1:3])
# Fixtures are loopback-only. Avoid inheriting host proxy settings in test processes.
for key in list(os.environ):
    if key.lower() in {"http_proxy", "https_proxy", "all_proxy", "bt_udp_socks_proxy"}:
        del os.environ[key]
COMMON = ["--no-conf", "--enable-dht=false", "--enable-dht6=false", "--bt-enable-lpd=false",
          "--enable-peer-exchange=false", "--disable-ipv6=true", "--no-proxy=127.0.0.1",
          "--file-allocation=none", "--interface=127.0.0.1", "--dir=."]
DATA = b"first" * 3001
TAIL = b"second" * 17000
BODY = DATA + TAIL


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait(check, timeout=22):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if value := check():
            return value
        time.sleep(.15)
    raise AssertionError(f"Timeout waiting for {check}")


def torrent(name, data, announce, multi=False):
    info = {b"name": name.encode(), b"piece length": 16384,
            b"pieces": b"".join(hashlib.sha1(data[i:i+16384]).digest()
                                 for i in range(0, len(data), 16384))}
    if multi:
        info[b"files"] = [{b"length": len(DATA), b"path": [b"first.dat"]},
                          {b"length": len(TAIL), b"path": [b"sub", b"tail.dat"]}]
    else:
        info[b"length"] = len(data)
    return (encode({b"info": info, b"announce": announce.encode()}),
            hashlib.sha1(encode(info)).hexdigest())


class Tracker(http.server.BaseHTTPRequestHandler):
    def request_data(self):
        if self.path.startswith("/announce"):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            port = int(query["port"][0])
            if port == self.server.seed_port:
                self.server.ready.set()
                peers = b""
            else:
                peers = socket.inet_aton("127.0.0.1") + struct.pack("!H", self.server.seed_port)
            body = encode({b"interval": 120, b"peers": peers, b"complete": 1, b"incomplete": 1})
        elif self.path.startswith("/plain"):
            body = DATA
        else:
            body = self.server.torrent
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(body)

    do_GET = do_HEAD = request_data

    def log_message(self, *args):
        pass


def client(exe, *args):
    return [exe, *COMMON, f"--listen-port={free_port()}", "--seed-time=0",
            *(["--resume-db=resume.db"] if exe != ARIA else []), *args]


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
    proc.wait(8)


@contextmanager
def notifications(port):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        key = base64.b64encode(os.urandom(16)).decode()
        sock.sendall((f"GET /jsonrpc HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                      f"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n").encode())
        with sock.makefile("rb") as stream:
            assert b"101 " in stream.readline()
            while stream.readline().strip():
                pass

            def events(gid):
                seen = []
                while True:
                    kind, size = stream.read(2)
                    assert kind == 129 and size < 127, (kind, size)
                    if size == 126:
                        size = int.from_bytes(stream.read(2), "big")
                    event = json.loads(stream.read(size))
                    if event["params"][0]["gid"] == gid:
                        seen.append(event["method"])
                        if seen[-1] == "aria2.onDownloadComplete":
                            return seen

            yield events


def rpc(root, exe, base, data, digest, seed, *, conflicts=False):
    root.mkdir()
    port = free_port()
    proc = subprocess.Popen(client(exe, "--enable-rpc", "--rpc-secret=local",
                                   f"--rpc-listen-port={port}", "--pause-metadata=true",
                                   "--rpc-save-upload-metadata=" + ("false" if conflicts else "true")),
                            cwd=root, stdout=subprocess.DEVNULL)

    def call(method, *args, error=False):
        con = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
        try:
            con.request("POST", "/jsonrpc", json.dumps({"jsonrpc": "2.0", "id": 1,
                        "method": "aria2." + method, "params": ["token:local", *args]}))
            obj = json.loads(con.getresponse().read())
            assert ("error" in obj) == error, (method, obj)
            return obj.get("result")
        finally:
            con.close()

    def ready():
        assert proc.poll() is None, proc.returncode
        try:
            return call("getVersion")
        except OSError:
            return None

    def reached(gid, state):
        s = call("tellStatus", gid)
        assert s["status"] != "error", s
        return s if s["status"] == state else None

    try:
        print(exe.name, wait(ready)["version"], flush=True)
        if conflicts:
            # Two distinct, trackerless swarms sharing a name. Do not allow overwrite
            # to take an active writer's reservation, even across pause/unpause.
            def competing(byte):
                info = {b"name": b"occupied", b"length": 1, b"piece length": 16384,
                        b"pieces": hashlib.sha1(byte).digest()}
                return base64.b64encode(encode({b"info": info})).decode()

            first = call("addTorrent", competing(b"a"))
            wait(lambda: reached(first, "active"))
            assert not list(root.glob("*.torrent"))
            call("addTorrent", competing(b"a"), error=True)
            call("pause", first)
            wait(lambda: reached(first, "paused"))
            second = call("addTorrent", competing(b"b"), [], {"auto-file-renaming": "false",
                                                              "allow-overwrite": "true"})
            wait(lambda: call("tellStatus", second)["status"] == "error")
            assert call("tellStatus", second)["errorCode"] == "11"
            assert call("tellStatus", first)["status"] == "paused"
            call("unpause", first)
            wait(lambda: reached(first, "active"))
            call("remove", first)
            wait(lambda: call("tellStatus", first)["status"] == "removed")
            # Different subpaths may share the same top-level directory.
            one = call("addTorrent", competing(b"a"), [], {"index-out": "1=shared/a"})
            two = call("addTorrent", competing(b"b"), [], {"index-out": "1=shared/b"})
            for gid, name in ((one, "a"), (two, "b")):
                wait(lambda: reached(gid, "active"))
                assert Path(call("getFiles", gid)[0]["path"]).parts[-2:] == ("shared", name)
            for gid in (one, two):
                call("remove", gid)
                wait(lambda: reached(gid, "removed"))
            call("shutdown")
            # Removing the other tasks leaves the path conflict in the results.
            code = proc.wait(12)
            assert code == 11, code
            return
        encoded = base64.b64encode(data).decode()
        call("addTorrent", "%%bad", error=True)
        gid = call("addTorrent", encoded, [], {"pause": "true"}, 0)
        s = call("tellStatus", gid, ["gid", "status", "infoHash"])
        print("addTorrent", s, flush=True)
        assert s == {"gid": gid, "status": "paused", "infoHash": digest}
        assert len(call("getFiles", gid)) == 2
        assert (root / (hashlib.sha1(data).hexdigest()+".torrent")).read_bytes() == data
        call("remove", gid)
        if exe != ARIA:
            wait(lambda: call("tellStatus", gid)["status"] == "removed")
        for mode in ["false", "true", "mem"]:
            with notifications(port) as events:
                parent = call("addUri", [f"{base}/{mode}.torrent"], {"follow-torrent": mode})
                status = wait(lambda: reached(parent, "complete"))
                observed = events(parent)
                assert observed == ["aria2.onDownloadStart", "aria2.onDownloadComplete"], observed
            children = status.get("followedBy", [])
            print(mode, parent, children, observed, flush=True)
            assert (root / (mode+".torrent")).exists() == (mode != "mem")
            assert len(children) == int(mode != "false")
            if children:
                child = wait(lambda: reached(children[0], "paused"))
                assert child["following"] == parent and child["infoHash"] == digest, child
                call("remove", children[0])
                if exe != ARIA:
                    wait(lambda: call("tellStatus", children[0])["status"] == "removed")
        options = {"bt-metadata-only": "true", "bt-save-metadata": "true"}
        magnet = "magnet:?xt=urn:btih:" + digest + "&tr=" + urllib.parse.quote(base + "/announce", safe="")
        with seed():
            meta = call("addUri", [magnet], options)
            status = wait(lambda: reached(meta, "complete"))
        print("metadata only", status["status"], flush=True)
        assert not status.get("followedBy") and not (root / "sample").exists()
        assert (root / (digest + ".torrent")).exists()
        if exe == ARIA:
            return
        cached = call("addUri", [magnet], {**options, "bt-load-saved-metadata": "true"})
        assert not wait(lambda: reached(cached, "complete")).get("followedBy")
        assert not (root / "sample").exists()
        gid = call("addUri", [magnet], {"bt-load-saved-metadata": "true", "pause": "true"})
        assert len(call("getFiles", gid)) == 2
        call("remove", gid)
        with seed():
            meta = call("addUri", [magnet])
            status = wait(lambda: reached(meta, "complete"))
        print("magnet child", status.get("followedBy"), flush=True)
        content = status["followedBy"][0]
        assert wait(lambda: reached(content, "paused"))["following"] == meta
        with seed(), notifications(port) as events:
            call("unpause", content)
            for _ in range(16):
                assert set(call("tellStatus", content, ["gid", "downloadSpeed"])) == {"gid", "downloadSpeed"}
            wait(lambda: reached(content, "complete"))
            observed = events(content)
            assert observed == ["aria2.onDownloadStart", "aria2.onBtDownloadComplete",
                                "aria2.onDownloadComplete"], observed
        assert (root / "sample/sub/tail.dat").read_bytes() == TAIL
        print("magnet content verified", flush=True)
        never = "magnet:?xt=urn:btih:" + "12"*20
        for _ in range(4):
            pending = call("addUri", [never])
            wait(lambda: reached(pending, "active"))
            call("pause", pending)
            call("unpause", pending)
            wait(lambda: reached(pending, "active"))
            call("getPeers", pending)
            call("remove", pending)
            state = wait(lambda: reached(pending, "removed"))
            assert not state.get("followedBy")
        exiting = call("addUri", [never])
        wait(lambda: reached(exiting, "active"))
        call("shutdown")
        code = proc.wait(12)
        print("shutdown", code, flush=True)
        assert code in (0, 7), code
    finally:
        stop(proc)


@contextmanager
def seeder(src, path, server):
    server.seed_port = free_port()
    server.ready = threading.Event()
    seed = subprocess.Popen([ARIA, *COMMON, "--quiet=true", f"--listen-port={server.seed_port}",
                             "--seed-time=30", "--seed-ratio=0", "--check-integrity=true", "-T", path],
                            cwd=src, stdout=subprocess.DEVNULL)
    try:
        assert server.ready.wait(14), seed.poll()
        yield
    except BaseException:
        print("Seed status at failure", seed.poll(), flush=True)
        raise
    finally:
        stop(seed)


def collision(root, base, download, first):
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Tracker) as second:
        threading.Thread(target=second.serve_forever, daemon=True).start()
        try:
            # A different swarm, identical root and child names.
            data = b"z" * len(BODY)
            src = root / "other"
            (src / "sample/sub").mkdir(parents=True)
            (src / "sample/first.dat").write_bytes(data[:len(DATA)])
            (src / "sample/sub/tail.dat").write_bytes(data[len(DATA):])
            path = root / "other.torrent"
            announce = f"http://127.0.0.1:{second.server_port}/announce"
            second.torrent, _ = torrent("sample", data, announce, True)
            path.write_bytes(second.torrent)
            with seeder(src, path, second):
                folder = download("collision", "-j3", first, path, base+"/plain")
                contents = {p.read_bytes() + (p.parent / "sub/tail.dat").read_bytes()
                            for p in folder.glob("sample*/first.dat")}
                assert contents == {data, BODY}, len(contents)
                assert (folder / "plain").read_bytes() == DATA
        finally:
            second.shutdown()


def run(root, server):
    base = f"http://127.0.0.1:{server.server_port}"
    server.torrent, digest = torrent("sample", BODY, base+"/announce", True)
    src = root / "seed"
    (src / "sample/sub").mkdir(parents=True)
    (src / "sample/first.dat").write_bytes(DATA)
    (src / "sample/sub/tail.dat").write_bytes(TAIL)
    path = root / "local.torrent"
    path.write_bytes(server.torrent)

    def seed():
        return seeder(src, path, server)

    def download(label, *args, code=0):
        folder = root / label
        folder.mkdir()
        result = subprocess.run(client(EXE, "--stop=20", *args), cwd=folder,
                                capture_output=True, timeout=30)
        print(label, result.returncode, result.stdout[-320:], flush=True)
        assert result.returncode == code, (result, list(folder.rglob("*")))
        return folder

    if "reference" in sys.argv or "both" in sys.argv:
        rpc(root / "reference", ARIA, base, server.torrent, digest, seed)
        if "reference" in sys.argv:
            return
    rpc(root / "conflicts", EXE, base, server.torrent, digest, seed, conflicts=True)
    if "rpc" in sys.argv:
        rpc(root / "rpc", EXE, base, server.torrent, digest, seed)
        return
    with seed():
        print("seed ready", digest, flush=True)

        folder = download("selected", "--select-file=2", "--index-out=2=chosen.bin", "-T", path)
        assert (folder / "chosen.bin").read_bytes() == TAIL
        assert not (folder / "sample/first.dat").exists()
        download("invalid", "--select-file=3", path, code=28)
        download("escape", "--index-out=1=../outside", path, code=28)
        assert not (root / "outside").exists()
        download("duplicate", path, path, code=12)
        download("proxy", "--bt-backend=libtorrent", "--all-proxy=http://127.0.0.1:1", path, code=28)
        download("invalid-magnet", "magnet:?xt=urn:btih:bad", code=27)
    with seeder(src, path, server):
        collision(root, base, download, path)
    rpc(root / "rpc", EXE, base, server.torrent, digest, seed)
    (src / "single.dat").write_bytes(TAIL)
    single = root / "single.torrent"
    single.write_bytes(torrent("single.dat", TAIL, base + "/announce")[0])
    with seeder(src, single, server):
        assert (download("single", single) / "single.dat").read_bytes() == TAIL
    with seed():
        magnet = f"magnet:?xt=urn:btih:{digest}&tr=" + urllib.parse.quote(base + "/announce", safe="")
        folder = download("magnet", "--bt-metadata-only", "--bt-save-metadata", magnet)
        assert (folder / (digest + ".torrent")).is_file()
        assert not (folder / "sample").exists()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Tracker) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            run(Path(tmp), server)
        finally:
            server.shutdown()
