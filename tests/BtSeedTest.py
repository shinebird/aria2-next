"""Native v1 upload tests. Only the independent native seed is returned by the tracker."""
from contextlib import contextmanager, ExitStack
import hashlib
import http.server
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from BitTorrentTransferTest import ARIA, EXE, client, wait
from BtSingleFileTest import BLOCK, frame, read
from TorrentTest import encode

PIECE = 2 * BLOCK
BODY = bytes((i * 17 + i // 65536) % 251 for i in range(5 * BLOCK + 723))
HOST = "127.0.0.1"
PEER_ID = b"S" * 20


class Announce(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        state = self.server
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, encoding="latin1")
        assert q["info_hash"][0].encode("latin1") == state.digest
        peers = b""
        if q["peer_id"][0].encode("latin1") == PEER_ID:
            state.events.append((q.get("event", [""])[0], int(q["port"][0]),
                                 int(q["uploaded"][0]), int(q["left"][0]), int(q["downloaded"][0])))
        else:
            state.downloaders += 1
            peers = socket.inet_aton(HOST) + struct.pack("!H", state.events[0][1])
        body = encode({b"interval": 1, b"peers": peers, b"complete": 1, b"incomplete": 1})
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def prepare(root, tracker, multi, empty):
    pieces = b"".join(hashlib.sha1(BODY[i:i + PIECE]).digest()
                      for i in range(0, len(BODY), PIECE))
    info = {b"piece length": PIECE, b"pieces": pieces}
    if multi:
        files = {"data/a": BODY[:15005], "data/sub/b": BODY[15005:]}
        if empty:
            files = {"data/a": files["data/a"], "data/empty": b"",
                     "data/sub/b": files["data/sub/b"], "data/last": b""}
        info[b"name"] = b"data"
        info[b"files"] = [{b"length": len(data), b"path": path.encode().split(b"/")[1:]}
                          for path, data in files.items()]
    else:
        files = {"one.bin": BODY}
        info.update({b"name": b"one.bin", b"length": len(BODY)})
    for name, data in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    url = f"http://{HOST}:{tracker.server_port}/announce"
    (root / "test.torrent").write_bytes(encode({b"info": info, b"announce": url.encode()}))
    tracker.info = encode(info)
    tracker.digest = hashlib.sha1(tracker.info).digest()
    return files


def snapshot(root):
    return {p.relative_to(root): (p.stat().st_mtime_ns, p.read_bytes())
            for p in root.rglob("*") if p.is_file()}


def closed(sock):
    try:
        assert sock.recv(1) == b""
    except ConnectionResetError:
        pass


def assert_events(events, total):
    port = events[0][1]
    assert port > 0 and events[0] == ("started", port, 0, 0, 0), events
    assert events[-1] == ("stopped", port, total, 0, 0), events
    assert all(not e and p == port and not left and not down
               for e, p, _, left, down in events[1:-1]), events
    amounts = [row[2] for row in events]
    assert amounts == sorted(amounts), events
    with socket.socket() as probe:
        probe.settimeout(2)
        assert probe.connect_ex((HOST, port)) != 0


@contextmanager
def seed(multi=True, empty=True, rate=0, timeout=10000, dual=False, damage=None):
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as monitor, \
            http.server.HTTPServer((HOST, 0), Announce) as tracker:
        root = Path(tmp)
        tracker.events = []
        tracker.downloaders = tracker.total = 0
        tracker.root = root
        tracker.files = prepare(root, tracker, multi, empty)
        member = root / "data/sub/b"
        if damage == "missing":
            (root / "data/empty").unlink()
        if damage == "short":
            member.write_bytes(member.read_bytes()[:-1])
        if damage == "long":
            member.write_bytes(member.read_bytes() + b"!")
        if damage == "bad":
            member.write_bytes(bytes(member.stat().st_size))
        before = snapshot(root)
        monitor.bind((HOST, 0))
        monitor.listen()
        monitor.settimeout(10)
        worker = threading.Thread(target=tracker.serve_forever, args=(.05,), daemon=True)
        worker.start()
        command = [EXE, "--run_test=localSeed", "--", str(monitor.getsockname()[1]),
                   str(rate), str(timeout), "dual" if dual else "v4"]
        proc = subprocess.Popen(command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            with monitor.accept()[0]:
                if not damage or damage == "live":
                    wait(lambda: tracker.events or proc.poll() is not None, timeout=12)
                    assert tracker.events, proc.communicate(timeout=2)[0]
                    tracker.port = tracker.events[0][1]
                else:
                    proc.wait(timeout=8)
                yield tracker
            out = proc.communicate(timeout=8)[0]
            if damage:
                expected = b"Corrupt seed piece" if damage in ("bad", "live") else b"wrong-sized seed file"
                assert proc.returncode != 0 and expected in out, out
                if damage == "live":
                    assert_events(tracker.events, tracker.total)
                else:
                    assert not tracker.events, tracker.events
            else:
                assert proc.returncode == 0, out
                assert int(out.split(b"NATIVE UPLOADED ")[1].split()[0]) == tracker.total, out
                assert_events(tracker.events, tracker.total)
            if damage != "live":
                assert snapshot(root) == before
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            tracker.shutdown()
            worker.join()


def hello(digest, tag=b"R"):
    return b"\x13BitTorrent protocol" + bytes(8) + digest + tag * 20


@contextmanager
def peer(state, host=HOST, tag=b"R"):
    with socket.create_connection((host, state.port), timeout=6) as sock:
        sock.sendall(hello(state.digest, tag))
        assert read(sock, 68) == hello(state.digest, b"S")
        assert read(sock, 6) == frame(5, b"\xe0")
        sock.sendall(frame(2))
        assert read(sock, 5) == frame(1)
        yield sock


def req(index, offset=0, length=BLOCK, mid=6):
    return frame(mid, struct.pack("!III", index, offset, length))


def receive(state, sock, index, offset=0, length=BLOCK):
    start = index * PIECE + offset
    data = BODY[start:start + length]
    assert len(data) == length
    assert read(sock, 13 + length) == frame(7, struct.pack("!II", index, offset) + data)
    state.total += length


def protocol():
    with seed(dual=True) as s:
        for digest, tag in [(bytes(20), b"R"), (s.digest, b"S")]:
            with socket.create_connection((HOST, s.port), timeout=4) as sock:
                sock.sendall(hello(digest, tag))
                closed(sock)
        with peer(s) as a, peer(s, "::1", b"V") as b:
            # A request straddles two files and skips an empty member. The last
            # piece has one full block and a short tail.
            a.sendall(req(2, BLOCK, 723) + req(0, 12000, 9000))
            b.sendall(req(1, BLOCK) + req(1))
            receive(s, a, 2, BLOCK, 723)
            receive(s, a, 0, 12000, 9000)
            receive(s, b, 1, BLOCK)
            receive(s, b, 1)
            a.sendall(frame(3))
            assert read(a, 5) == frame(0)
            a.sendall(frame(2))
            assert read(a, 5) == frame(1)
            a.sendall(req(2, BLOCK, 724))
            closed(a)
            b.sendall(req(3))
            closed(b)
        print("dual-stack, handshake, interest, offsets, bounds", s.total, flush=True)


def extensions():
    with seed() as s:
        def greeting(tag):
            h = bytearray(hello(s.digest, tag))
            h[25] = 0x10
            return h

        with socket.create_connection((HOST, s.port), timeout=6) as sock:
            mapping = frame(20, b"\0" + encode({b"m": {b"ut_metadata": 7}}))
            sock.sendall(greeting(b"E") + mapping)
            assert read(sock, 68) == greeting(b"S")
            offer = {b"m": {b"ut_metadata": 1}, b"metadata_size": len(s.info), b"reqq": 64}
            expected = frame(20, b"\0" + encode(offer)) + frame(5, b"\xe0")
            assert read(sock, len(expected)) == expected
            # Metadata is independent of file interest and does not count towards seed bytes.
            sock.sendall(frame(20, b"\x01" + encode({b"msg_type": 0, b"piece": 0})))
            header = encode({b"msg_type": 1, b"piece": 0, b"total_size": len(s.info)})
            expected = frame(20, b"\x07" + header + s.info)
            assert read(sock, len(expected)) == expected
            # An incremental update, an unknown ID and a disable must not break uploads.
            update = frame(20, b"\0" + encode({b"m": {b"ut_pex": 3}}))
            disable = frame(20, b"\0" + encode({b"m": {b"ut_metadata": 0}}))
            sock.sendall(update + frame(20, b"\x07ignored") + disable + frame(2))
            assert read(sock, 5) == frame(1)
            sock.sendall(req(0))
            receive(s, sock, 0)
        with peer(s) as legacy:
            legacy.sendall(mapping)
            closed(legacy)
        print("extended seed handshake and legacy rejection", s.total, flush=True)


def cancel_and_rate():
    with seed(rate=2 * BLOCK) as s, peer(s) as a, peer(s, tag=b"B") as b:
        start = time.monotonic()
        a.sendall(req(0))
        receive(s, a, 0)
        a.sendall(req(1) + req(2) + req(1, mid=8) + req(2, mid=8) + req(0, BLOCK))
        b.sendall(req(1, BLOCK) + req(0) + req(2))
        receive(s, a, 0, BLOCK)
        receive(s, b, 1, BLOCK)
        receive(s, b, 0)
        receive(s, b, 2)
        elapsed = time.monotonic() - start
        # Initial burst is one block. Five frames shared by both receivers.
        assert elapsed >= 1.85, elapsed
        wait(lambda: any(not event and uploaded for event, _, uploaded, _, _ in s.events), 5)
        print("cancel, periodic updates, shared rate", s.total, round(elapsed, 3), flush=True)

    with seed(rate=1) as s, peer(s) as a:
        a.sendall(req(0))
        receive(s, a, 0)
        a.sendall(req(1) * 257)
        closed(a)

    # Keep a socket open across session shutdown during a very long token wait.
    with ExitStack() as peers:
        with seed(rate=1) as s:
            a = peers.enter_context(peer(s))
            a.sendall(req(0))
            receive(s, a, 0)
            a.sendall(req(1) + req(1, mid=8) + frame(3))
            assert read(a, 5) == frame(0)
            a.sendall(frame(2))
            assert read(a, 5) == frame(1)
            a.sendall(req(1))
        closed(a)


def slots():
    with seed(timeout=3000) as s, ExitStack() as peers:
        sockets = [peers.enter_context(peer(s, tag=bytes([65 + i]))) for i in range(4)]
        with socket.create_connection((HOST, s.port), timeout=3) as excess:
            closed(excess)
        # The full window is legal on every slot, including out-of-order reads.
        requests = [(i % 2, i * 547 % (PIECE - 2051), 2051) for i in range(64)]
        batch = b"".join(req(*r) for r in requests)
        for sock in sockets:
            sock.sendall(batch)
        for sock in sockets:
            for r in requests:
                receive(s, sock, *r)
        for sock in sockets:
            closed(sock)
        with peer(s) as fresh:
            fresh.sendall(req(0))
            receive(s, fresh, 0)
        print("4 x 64 requests, connection cap, idle timeout and slot reuse", s.total, flush=True)


def damaged():
    for kind in ("short", "long", "bad", "missing"):
        with seed(damage=kind):
            pass
    with seed(damage="live") as s, peer(s) as a:
        a.sendall(req(0))
        receive(s, a, 0)
        member = s.root / "data/sub/b"
        member.write_bytes(bytes(member.stat().st_size))
        a.sendall(req(1))
        closed(a)
    print("invalid sources rejected, live corruption withdrew seed", flush=True)


def reference(multi):
    with seed(multi=multi, empty=False) as s, tempfile.TemporaryDirectory() as tmp:
        cmd = client(ARIA, "-T", str(s.root / "test.torrent"))
        result = subprocess.run(cmd, cwd=tmp, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=35)
        assert result.returncode == 0 and s.downloaders, result.stdout[-2000:]
        for name, data in s.files.items():
            assert (Path(tmp) / name).read_bytes() == data, name
        s.total = len(BODY)
        print("aria2c", list(s.files), s.total, hashlib.sha256(BODY).hexdigest(), flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("These interop fixtures require Python assertions")
    if sys.argv[2] == "local":
        protocol()
        extensions()
        cancel_and_rate()
        slots()
        damaged()
    else:
        reference(False)
        reference(True)
