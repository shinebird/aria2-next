"""Exercise manifest expansion and piece repair against deterministic local mirrors."""
import contextlib
import hashlib
import http.server
import socket
import subprocess
import sys
import tempfile
import threading
import time
import xmlrpc.client
from pathlib import Path

exe = Path(sys.argv[1]).resolve()
piece = 32768
data = bytes(range(256)) * 512
bad = data[:piece] + bytes(piece) + data[2 * piece:]
requests = []


class Mirror(http.server.BaseHTTPRequestHandler):
    def serve(self, body):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/dir/manifest")
            self.end_headers()
            return
        if self.path == "/dir/manifest":
            payload = manifest.replace(origin + "/", "../").encode()
        else:
            payload = bad if self.path == "/bad" else data
        start, end = 0, len(payload) - 1
        bounds = self.headers.get("Range")
        if bounds:
            low, high = bounds[6:].split("-")
            start, end = int(low), int(high) if high else end
        self.send_response(206 if bounds else 200)
        self.send_header("Content-Type", "application/metalink4+xml" if self.path == "/dir/manifest" else "application/octet-stream")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(end - start + 1))
        if bounds:
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
        self.end_headers()
        if body:
            requests.append((self.path, start, end))
            try:
                if self.path == "/slow":
                    for offset in range(start, end + 1, 2048):
                        self.wfile.write(payload[offset:min(offset + 2048, end + 1)])
                        time.sleep(.025)
                else:
                    self.wfile.write(payload[start:end + 1])
            except ConnectionError:
                pass

    def do_GET(self):
        self.serve(True)

    def do_HEAD(self):
        self.serve(False)

    def log_message(self, *args):
        pass


def wait_for(check):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.03)
    raise AssertionError("RPC state timed out")


@contextlib.contextmanager
def rpc_server(root, reload=False):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    args = [str(exe), "--no-conf", "--enable-rpc", f"--rpc-listen-port={port}", "--no-proxy=127.0.0.1",
            "--save-session=session.txt", "--resume-db=state.db", "--dir=.", "--io-threads=2",
            "--disk-cache=0", "--file-allocation=none"]
    if reload:
        args.append("--input-file=session.txt")
    proc = subprocess.Popen(args, cwd=root)
    try:
        with xmlrpc.client.ServerProxy(f"http://127.0.0.1:{port}/rpc") as client:
            def ready():
                if proc.poll() is not None:
                    raise AssertionError(f"RPC process exited with {proc.returncode}")
                try:
                    with socket.create_connection(("127.0.0.1",port), timeout=.25):
                        return True
                except OSError:
                    return False
            wait_for(ready)
            yield client.aria2
            client.aria2.shutdown()
            assert proc.wait(8) in (0, 7)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def restart_test(origin):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        xml = manifest.replace(origin + "/bad", origin + "/slow").replace(origin + "/good", origin + "/slow")
        xml = xml.replace("</metalink>", f'<file name="peer"><url>{origin}/good</url></file></metalink>')
        with rpc_server(root) as rpc:
            slow, peer = rpc.addMetalink(xmlrpc.client.Binary(xml.encode()), {"split":"1"})
            wait_for(lambda: int(rpc.tellStatus(slow)["completedLength"]) >= piece)
            rpc.pause(slow)
            wait_for(lambda: rpc.tellStatus(slow)["status"] == "paused")
            wait_for(lambda: rpc.tellStatus(peer)["status"] == "complete")
            rpc.saveSession()
            session = (root/"session.txt").read_text()
            assert slow in session and peer not in session and "metalink-integrity=" in session
        with (root/"sub/result").open("r+b") as f:
            f.write(b"!")
        with rpc_server(root, reload=True) as rpc:
            assert rpc.tellStatus(slow)["status"] == "paused"
            rpc.unpause(slow)
            wait_for(lambda: rpc.tellStatus(slow)["status"] == "complete")
            assert (root/"sub/result").read_bytes() == data
            parent = rpc.addUri([origin+"/redirect"], {"follow-metalink":"mem"})
            wait_for(lambda: rpc.tellStatus(parent)["status"] == "complete")
            children = rpc.tellStatus(parent)["followedBy"]
            assert len(children) == 1
            wait_for(lambda: rpc.tellStatus(children[0])["status"] == "complete")
            child_path = Path(rpc.getFiles(children[0])[0]["path"])
            assert child_path.read_bytes() == data


with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mirror) as server:
    origin = f"http://127.0.0.1:{server.server_port}"
    digest = hashlib.sha256(data).hexdigest()
    hashes = "".join(f"<hash>{hashlib.sha256(data[i:i+piece]).hexdigest()}</hash>" for i in range(0, len(data), piece))
    manifest = (f'<metalink xmlns="urn:ietf:params:xml:ns:metalink"><file name="sub/result">'
                f'<size>{len(data)}</size><hash type="sha-256">{digest}</hash><pieces type="sha-256" length="{piece}">{hashes}</pieces>'
                f'<url priority="1">{origin}/bad</url><url priority="2">{origin}/good</url></file></metalink>')
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        restart_test(origin)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            invalid = manifest.replace(origin+"/good", origin+"/bad")
            (root/"bad.meta4").write_text(invalid)
            args = [str(exe), "--no-conf", "--dir=.", "--resume-db=state.db", "--no-proxy=127.0.0.1",
                    "--uri-selector=inorder", "--max-tries=2", "-M", "bad.meta4"]
            failure = subprocess.run(args, cwd=root, timeout=20)
            assert failure.returncode == 32, failure.returncode
        with tempfile.TemporaryDirectory() as tmp:
            xml = manifest.replace("</metalink>", f'<file name="../escape"><url>{origin}/good</url></file></metalink>')
            requests.clear()
            failure = subprocess.run([str(exe), "--no-conf", "--dir=.", "--resume-db=state.db", "-M", "-"],
                                     input=xml.encode(), cwd=tmp, timeout=15)
            assert failure.returncode and not requests

        for mode in ("local", "mem", "true", "false", "legacy"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                args = [str(exe), "--no-conf", "--no-proxy=127.0.0.1", "--resume-db=state.db", "--dir=.",
                        "--file-allocation=none", "--split=1", "--uri-selector=inorder", "--max-tries=2"]
                if mode == "legacy":
                    (root/"legacy.metalink").write_text(f'<metalink xmlns="http://www.metalinker.org/"><files><file name="sub/result"><resources><url>{origin}/good</url></resources></file></files></metalink>')
                    args.append("legacy.metalink")
                elif mode == "local":
                    (root/"input.meta4").write_text(manifest)
                    args.extend(["-M", "input.meta4"])
                else:
                    args.extend([f"--follow-metalink={mode}", origin+"/redirect"])
                requests.clear()
                subprocess.run(args, cwd=root, check=True, timeout=30)
                if mode != "false":
                    assert (root/"sub/result").read_bytes() == data
                if mode in ("mem", "true", "local"):
                    assert ("/good", piece, 2 * piece - 1) in requests, requests
                if mode in ("mem", "true", "false"):
                    assert (root/"manifest").exists() == (mode != "mem")
    finally:
        server.shutdown()
