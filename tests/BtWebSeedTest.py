"""Independent loopback HTTP origins for BEP 19. No public tracker or DHT."""
from contextlib import contextmanager
import hashlib
import http.server
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from BitTorrentTransferTest import COMMON, free_port
from BtHttpsTrackerTest import certificate
from TorrentTest import encode


TEST = Path(sys.argv[1]).resolve()
REFERENCE = sys.argv[2]
DATA = bytes((i * 17 + 3) % 256 for i in range(131072 + 7))
FILE = "/base/original%20%23%20100%25.bin"
RANGES = ["bytes=0-65535", "bytes=65536-131071", "bytes=131072-131078"]
FAULTS = ("ignored", "start", "end", "size", "missing", "duplicate", "length",
          "gzip", "br", "short", "long", "big-chunk", "small-chunk", "redirect",
          "failure", "oversize", "trailer")


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        bounds = self.headers.get("Range")
        self.server.gets.append((self.path, bounds, self.headers))
        i = len(self.server.gets) - 1
        case = self.server.case
        if case == "faults":
            case = FAULTS[i] if i < len(FAULTS) else "good"
        if callable(case):
            case = case(i)
        payload = self.server.payload
        if isinstance(payload, dict):
            if self.path not in payload:
                self.send_error(404)
                return
            payload = payload[self.path]
        first, last = 0, len(payload) - 1
        if bounds:
            a, b = re.fullmatch(r"bytes=(\d+)-(\d*)", bounds).groups()
            first, last = int(a), int(b) if b else last
        full = case in ("ignored", "whole") or not bounds
        if full and case != "ignored":
            first, last = 0, len(payload) - 1
        data = payload[first:last + 1]
        if case == "corrupt":
            pos = min(16384, len(data) - 1)
            data = data[:pos] + bytes([data[pos] ^ 1]) + data[pos + 1:]
        if case == "redirect":
            self.send_response(302)
            self.send_header("Location", "/unexpected")
        elif case == "failure":
            self.send_response(416)
        else:
            self.send_response(200 if full else 206)
        if not full and case != "missing":
            value = (f"bytes {first + (case == 'start')}-{last + (case == 'end')}"
                     f"/{len(payload) + (case == 'size')}")
            self.send_header("Content-Range", value)
            if case == "duplicate":
                self.send_header("Content-Range", value)
        if case in ("gzip", "br"):
            self.send_header("Content-Encoding", case)
        if case == "oversize":
            self.send_header("X-Long", "x" * 17000)
        if case in ("short", "closing"):
            self.send_header("Connection", "close")
            self.close_connection = True
        self.send_header("Set-Cookie", "token=from-mirror; Path=/")
        if case == "headers":
            self.server.stalled.set()
            self.server.release.wait(6)
            return
        chunked = case in ("chunks", "big-chunk", "small-chunk", "trailer")
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            size = len(data) + (case == "long") - (case == "length")
            self.send_header("Content-Length", str(size))
        try:
            self.end_headers()
            if case in ("short", "small-chunk"):
                data = data[:-1]
            if case in ("long", "big-chunk"):
                data += b"!"
            if case == "body":
                self.wfile.write(data[:1])
                self.server.stalled.set()
                self.server.release.wait(6)
                return
            if chunked:
                for pos in range(0, len(data), 3079):
                    chunk = data[pos:pos + 3079]
                    self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                trailer = b"Content-Encoding: gzip\r\n" if case == "trailer" else b"X-Fixture: done\r\n"
                self.wfile.write(b"0\r\n" + trailer + b"\r\n")
            else:
                self.wfile.write(data)
        except ConnectionError:
            pass


@contextmanager
def origin(case="good", host="127.0.0.1", pair=None, payload=DATA):
    bind = socket.getaddrinfo(host, 0, type=socket.SOCK_STREAM)[0][4][0]
    assert bind in ("127.0.0.1", "::1")
    names, records, failures = [], [], []
    if pair:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*pair)
        ctx.set_servername_callback(lambda sock, name, context: names.append(name))

    class Server(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ":" in bind else socket.AF_INET

        def finish_request(self, request, address):
            self.connections += 1
            request.settimeout(7)
            try:
                if pair:
                    deadline = time.monotonic() + 3
                    while len(header := request.recv(5, socket.MSG_PEEK)) < 5:
                        assert header and time.monotonic() < deadline
                    assert header[0] == 22
                    records.append(int.from_bytes(header[3:5], "big"))
                    if case == "handshake":
                        self.stalled.set()
                        self.release.wait(6)
                        return
                    with ctx.wrap_socket(request, server_side=True) as conn:
                        super().finish_request(conn, address)
                else:
                    super().finish_request(request, address)
            except (ConnectionError, ssl.SSLError):
                # The client closes on invalid headers, certificate rejection or cancellation.
                pass
            except Exception as e:
                failures.append(repr(e))

    with Server((bind, 0), Origin) as server:
        server.payload = payload
        server.case, server.gets, server.connections = case, [], 0
        server.names, server.records = names, records
        server.stalled, server.release = threading.Event(), threading.Event()
        server.authority = f"{'[::1]' if host == '::1' else host}:{server.server_port}"
        server.url = f"{'https' if pair else 'http'}://{server.authority}"
        thread = threading.Thread(target=server.serve_forever, args=(.025,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            thread.join()
        assert not failures, failures


def run(server, mode, path="/base/", ca="-", split="record", count=1):
    result = subprocess.run([TEST, "--run_test=loopback", "--", mode, server.url + path,
                             ca, split, str(count)], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=15)
    assert result.returncode == 0, (server.case, mode, server.url, result.stdout[-1500:])
    for _, _, headers in server.gets:
        assert headers["Host"] == server.authority and headers["Accept-Encoding"] == "identity"
        assert all(h not in headers for h in ("Cookie", "Authorization", "Proxy-Authorization",
                                              "Referer", "X-Download"))


def reads():
    for case, host in (("good", "127.0.0.1"), ("chunks", "::1"), ("closing", "127.0.0.1")):
        with origin(case, host) as server:
            run(server, "read")
            assert [(p, r) for p, r, _ in server.gets] == [(FILE, r) for r in RANGES]
            assert server.connections == (3 if case == "closing" else 1)
    with origin("whole") as server:
        run(server, "whole", "/direct%23data")
        assert [(p, r) for p, r, _ in server.gets] == [("/direct%23data", f"bytes=0-{len(DATA)-1}")]
    with origin() as server:
        run(server, "multi", "/original%20base")
        assert [p for p, _, _ in server.gets] == ["/original%20base/root%20%23/a%252Fb",
                                                  "/original%20base/root%20%23/sub/two"]
        assert server.connections == 1
    print("PASS contiguous ranges, short tail, multi-file targets, keep-alive and close", flush=True)


def failures():
    with origin("faults") as server:
        run(server, "errors", count=len(FAULTS))
        assert len(server.gets) == server.connections == len(FAULTS) + 1
        assert all(p == FILE and r == "bytes=2-8" for p, r, _ in server.gets)
    for host in ("127.0.0.1", "::1", "localhost"):
        with origin(host=host) as server:
            run(server, "reject", "/file?key=local")
            run(server, "invalid", "/file")
            assert not server.connections
    print("PASS malformed replies, no redirects, recovery and local address checks", flush=True)


def encrypted(root):
    cert = certificate(root, "loopback", "DNS:localhost,IP:127.0.0.1,IP:::1")
    other = certificate(root, "other", "DNS:example.invalid")
    for split, host in (("record", "localhost"), ("tcp", "::1"), ("record", "127.0.0.1")):
        with origin(host=host, pair=cert) as server:
            run(server, "read", ca=cert[0], split=split)
            assert [r for _, r, _ in server.gets] == RANGES
            assert server.connections == 1 and server.names == ["localhost" if host == "localhost" else None]
            assert (server.records == [64] if split == "record" else server.records[0] > 64)
    for pair in (cert, other):
        with origin(pair=pair) as server:
            run(server, "reject", ca=other[0])
            assert server.connections == 1 and not server.gets
    for case in ("handshake", "headers", "body"):
        for mode in ("cancel", "timeout"):
            with origin(case, pair=cert if case != "headers" else None) as server:
                run(server, mode, ca=cert[0])
                assert server.stalled.is_set() and server.connections == 1
    print("PASS TLS verification, SNI, split modes, cancellation and deadlines", flush=True)


def reference(root):
    if REFERENCE == "local":
        return
    with origin() as server:
        info = {b"name": b"original # 100%.bin", b"length": len(DATA), b"piece length": 16384,
                b"pieces": b"".join(hashlib.sha1(DATA[i:i+16384]).digest()
                                     for i in range(0, len(DATA), 16384))}
        torrent = root / "sample.torrent"
        torrent.write_bytes(encode({b"info": info, b"url-list": (server.url + "/base/").encode()}))
        result = subprocess.run([REFERENCE, *COMMON, "--seed-time=0", f"--listen-port={free_port()}",
                                 "--index-out=1=local.bin", "--stop=10", "-T", torrent],
                                cwd=root, capture_output=True, timeout=15)
        assert result.returncode == 0, result
        assert (root / "local.bin").read_bytes() == DATA
        expected = [(p, r) for p, r, _ in server.gets]
        server.gets.clear()
        run(server, "whole")
        assert [(p, r) for p, r, _ in server.gets] == expected, expected
    print("PASS original aria2c target and byte interval despite local rename", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        reads()
        failures()
        reference(Path(tmp))
        if not shutil.which("openssl"):
            print("OpenSSL CLI unavailable for temporary certificates")
            raise SystemExit(77)
        encrypted(Path(tmp))
