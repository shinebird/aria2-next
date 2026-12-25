"""Loopback-only HTTP tracker and independent v1 seeds. The transfer executable is unmodified."""
from contextlib import contextmanager, ExitStack
import hashlib
import http.server
from pathlib import Path
import random
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from BtSingleFileTest import BLOCK, CLIENT, frame, metadata, read, request, send_piece
from TorrentTest import encode


class Seed:
    def __init__(self, job, host, role):
        self.job = job
        self.role = role
        self.family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sock = socket.socket(self.family)
        self.sock.bind((host, 0))
        self.sock.listen()
        self.sock.settimeout(.1)
        self.port = self.sock.getsockname()[1]
        self.address = socket.inet_pton(self.family, host) + struct.pack("!H", self.port)
        self.requests = []
        self.connections = 0
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        try:
            while not self.job.done.is_set():
                try:
                    conn, _ = self.sock.accept()
                except TimeoutError:
                    continue
                self.connections += 1
                with conn:
                    conn.settimeout(5)
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    try:
                        self.serve(conn)
                    except (EOFError, ConnectionError):
                        pass
        except Exception as error:
            self.job.errors.append(repr(error))
        finally:
            self.sock.close()

    def serves(self, piece):
        if self.role.startswith("stripe"):
            return piece % 4 == int(self.role[-1])
        if self.role == "none":
            return False
        if self.role == "first":
            return piece == 0
        if self.role == "even":
            return piece % 2 == 0
        if self.role == "odd":
            return piece % 2 == 1
        return True

    def serve(self, conn):
        job = self.job
        hello = read(conn, 68)
        assert hello[:20] == b"\x13BitTorrent protocol" and hello[28:48] == job.digest
        assert hello[48:] == job.peer_id
        bits = bytearray((job.count + 7) // 8)
        for i in range(job.count):
            if self.serves(i):
                bits[i // 8] |= 0x80 >> (i % 8)
        response = hello[:20] + bytes(8) + job.digest + bytes([self.port % 64]) * 20
        if self.role == "extensions":
            assert hello[25] & 0x10, hello
            response = response[:25] + b"\x10" + response[26:]
            mapping = frame(20, b"\0" + encode({b"m": {b"ut_metadata": 17}, b"v": b"fixture"}))
            conn.sendall(response + mapping[:7])
            expected = frame(20, b"\0d1:mdee")
            assert read(conn, len(expected)) == expected
            # Our advertised ID is not one the downloader has enabled locally.
            conn.sendall(mapping[7:] + frame(20, b"\x11ignored") + frame(5, bits))
        else:
            conn.sendall(response + frame(5, bits))
        first = read(conn, 5)
        if job.exchange and first[4] == 5:
            assert int.from_bytes(first[:4], "big") == 1 + len(bits)
            local = read(conn, len(bits))
            if job.count % 8:
                assert not local[-1] & (0xff >> (job.count % 8))
            first = read(conn, 5)
        assert first == frame(2)
        if self.role == "backup":
            assert job.started.wait(3)
        conn.sendall(frame(1))
        while True:
            if job.exchange:
                header = read(conn, 5)
                while header == struct.pack("!IB", 5, 4):
                    have = int.from_bytes(read(conn, 4), "big")
                    assert have < job.count
                    if job.case == "write":
                        assert have == 0, have
                    header = read(conn, 5)
                assert header == struct.pack("!IB", 13, 6)
                index, off, n = struct.unpack("!III", read(conn, 12))
            else:
                index, off, n = request(conn)
            assert index < job.count and self.serves(index) and off % BLOCK == 0
            pos = index * job.size + off
            assert off < job.size and n == min(BLOCK, job.size - off, len(job.data) - pos)
            self.requests.append((index, off))
            if self.role == "stall":
                job.started.set()
                job.done.wait(4)
                return
            if self.role == "cut" and len(self.requests) == 2:
                conn.shutdown(socket.SHUT_WR)
                while conn.recv(8192):
                    pass
                return
            if self.role in ("a", "b"):
                second = len(job.delivery) >= job.half
                fast = (self.role == "a") != (second and job.case == "swap")
                time.sleep(.001 if fast else .012)
            if self.role == "paced":
                time.sleep(.006)
            part = job.data[pos:pos + n]
            if self.role == "corrupt" and len(self.requests) == 1:
                part = bytes([part[0] ^ 1]) + part[1:]
            self.send_block(conn, index, off, part)
            job.delivery.append(self.role)

    def send_block(self, conn, index, off, part):
        send_piece(conn, index, off, part)


class Job:
    def __init__(self, root, index, case, base, tight):
        self.index, self.case = index, case
        self.exchange = case in ("write", "sync")
        self.prefix = root / f"task{index}"
        self.url = f"{base}/announce/{index}?fixture=643"
        self.peer_id = bytes([0x50 + index]) * 20
        self.size = (8 if case == "oversize" else 2 if tight else 16) * BLOCK
        full = 24 if case in ("mixed", "swap") else 4
        self.data = random.Random(643 + index).randbytes(full * self.size + 7)
        self.count = full + 1
        self.half = (len(self.data) // BLOCK) // 2
        self.digest = metadata(root, self.data, self.size, self.url)
        (root / "test.torrent").replace(self.prefix.with_suffix(".torrent"))
        self.started, self.done = threading.Event(), threading.Event()
        self.errors, self.events, self.delivery, self.seeds = [], [], [], []
        self.mode = case if case in ("write", "sync", "queued") else (
            "cancel" if case in ("cancel", "tracker-cancel") else "normal")
        if case in ("reference", "reference6", "empty", "invalid", "queued", "oversize", "tracker-cancel"):
            return
        if case in ("no-pieces", "first-only"):
            self.mode = "fallback"
        if case in ("full-slot", "rotate"):
            self.mode = case
        choices = {
            "extensions": [(4, "extensions")],
            "rotate": [(4, "first"), (4, "none"), (4, "odd"), (4, "plain")],
            "full-slot": [(4, "none"), (4, "plain")],
            "no-pieces": [(4, "none"), (4, "plain")],
            "first-only": [(4, "first"), (4, "plain")],
            "dual": [(4, "even"), (6, "odd")],
            "four": [(4, "stripe0"), (6, "stripe1"), (4, "stripe2"), (6, "stripe3"), (4, "spare")],
            "v6": [(6, "plain")],
            "recover": [(4, "cut"), (6, "plain")],
            "stall": [(6, "stall"), (4, "backup")],
            "mixed": [(4, "a"), (6, "b")],
            "swap": [(4, "a"), (6, "b")],
            "cancel": [(6, "stall")],
            "corrupt": [(4, "corrupt")],
            "paced": [(6, "paced")],
        }
        for family, role in choices.get(case, [(4, "plain")]):
            self.seeds.append(Seed(self, "::1" if family == 6 else "127.0.0.1", role))

    def close(self):
        self.done.set()
        for seed in self.seeds:
            seed.thread.join(6)
            assert not seed.thread.is_alive()
        assert not self.errors, self.errors

    def announce(self, values, server):
        port = int(values["port"][0])
        if self.case in ("reference", "reference6") and port == server.seed_port:
            server.ready.set()
            return {b"peers": b"", b"interval": 120}
        assert port == 42000 + self.index
        assert values["fixture"] == ["643"] and values["compact"] == ["1"]
        assert values["info_hash"][0].encode("latin1") == self.digest
        assert values["peer_id"][0].encode("latin1") == self.peer_id
        event = values.get("event", ["update"])[0]
        downloaded = int(values["downloaded"][0])
        left = int(values["left"][0])
        self.events.append((event, downloaded, left))
        if event == "started":
            prior = self.size if self.case == "first-only" and "backup" in values else 0
            assert (downloaded, left) == (prior, len(self.data) - prior)
        if event == "completed":
            assert self.prefix.with_suffix(".flushed").is_file()
            assert left == 0 and downloaded >= len(self.data)
        if event in ("completed", "stopped"):
            if self.case == "lost-ack" and event == "completed":
                return {b"failure reason": b"unavailable"}
            return {b"interval": 60, b"peers": b""}
        if self.case in ("timeout", "tracker-cancel") and len(self.events) == 1:
            time.sleep(1.2)
        if self.case == "invalid":
            return {b"peers6": b"short"}
        if self.case == "reference":
            return {b"peers": socket.inet_aton("127.0.0.1") + struct.pack("!H", server.seed_port)}
        if self.case == "reference6":
            return {b"peers6": socket.inet_pton(socket.AF_INET6, "::1") + struct.pack("!H", server.seed_port)}
        if self.mode in ("fallback", "full-slot"):
            seed = self.seeds[1 if "backup" in values else 0]
            return {b"interval": 120, b"peers": seed.address}
        active = self.seeds
        if self.case == "recover":
            active = self.seeds[:1] if event == "started" else self.seeds[1:]
        v4 = b"".join(x.address for x in active if x.family == socket.AF_INET)
        v6 = b"".join(x.address for x in active if x.family == socket.AF_INET6)
        if self.case == "dual":
            v6 = bytes(10) + b"\xff\xff" + v4 + v6
        reply = {b"interval": 0}
        if v4 or not v6:
            reply[b"peers"] = v4 + v4
        if v6:
            reply[b"peers6"] = v6 + v6
        return reply


class Tracker(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        uri = urllib.parse.urlsplit(self.path)
        job = self.server.jobs[int(uri.path.split("/")[-1])]
        try:
            reply = job.announce(urllib.parse.parse_qs(uri.query, encoding="latin1"), self.server)
            body = encode(reply)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except ConnectionError:
            pass
        except Exception as error:
            job.errors.append(repr(error))
            self.send_error(500)

    def log_message(self, *args):
        pass


class Tracker6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


@contextmanager
def tracker(ipv6):
    cls = Tracker6 if ipv6 else http.server.ThreadingHTTPServer
    addr = "::1" if ipv6 else "127.0.0.1"
    with cls((addr, 0), Tracker) as server:
        server.jobs = []
        worker = threading.Thread(target=server.serve_forever, args=(.03,), daemon=True)
        worker.start()
        try:
            yield server, f"http://{'[::1]' if ipv6 else addr}:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


@contextmanager
def seeder6(src, path, server):
    from BitTorrentTransferTest import ARIA, COMMON, stop

    with socket.socket(socket.AF_INET6) as reserved:
        reserved.bind(("::1", 0))
        server.seed_port = reserved.getsockname()[1]
    server.ready = threading.Event()
    flags = [arg for arg in COMMON if not arg.startswith(("--disable-ipv6=", "--interface=", "--no-proxy="))]
    proc = subprocess.Popen([ARIA, *flags, "--disable-ipv6=false", "--interface=::1", "--no-proxy=::1",
                             f"--listen-port={server.seed_port}", "--seed-time=30", "--seed-ratio=0",
                             "--check-integrity=true", "-T", path], cwd=src, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    try:
        if not server.ready.wait(10):
            stop(proc)
            raise AssertionError(proc.communicate()[0][-900:])
        yield
    finally:
        stop(proc)
        proc.stdout.close()


def verify(job, output, tight):
    case, index = job.case, job.index
    events = [e[0] for e in job.events]
    path = job.prefix.with_suffix(".bin")
    failures = {"cancel": "cancelled", "tracker-cancel": "cancelled", "queued": "cancelled",
                "sync": "sync failure", "write": "write failure", "oversize": "Piece exceeds task budget",
                "empty": "Tracker discovery exhausted", "invalid": "Invalid compact tracker length"}
    if case in failures:
        assert f"ERROR {index} {failures[case]}" in output, (case, output, events)
        assert f"RESULT {index} " not in output and "completed" not in events
        if case in ("queued", "oversize"):
            assert not events and not path.exists()
        elif case == "tracker-cancel":
            assert events == ["started"] and not path.exists(), events
        elif case == "invalid":
            assert events == ["started"] * 3 and not path.exists(), events
        elif case == "empty":
            assert events == ["started", "update", "update", "stopped"] and not path.exists(), events
        else:
            assert events == ["started", "stopped"], events
            size = {"write": job.size, "sync": len(job.data), "cancel": 0}[case]
            assert path.read_bytes() == job.data[:size] and not job.prefix.with_suffix(".flushed").exists()
            assert job.events[-1][2] == len(job.data) - size
        print("PASS", index, case, events, flush=True)
        return
    assert output.count(f"RESULT {index} ") == 1, (case, output, events)
    row = output.split(f"RESULT {index} ")[1].splitlines()[0]
    written, received, discoveries, retries, peak, drops, reclaimed, completed, stopped, *blocks = map(int, row.split())
    assert written == len(job.data) and path.read_bytes() == job.data, (case, row)
    assert retries == int(case == "corrupt") and received == written + retries * job.size, row
    assert sum(blocks) == (received + BLOCK - 1) // BLOCK, row
    assert 0 < peak <= (4 if tight else 64), row
    assert stopped == 1 and completed == int(case != "lost-ack")
    if job.mode in ("fallback", "full-slot"):
        assert discoveries == 1 and drops == 0, row
        assert events == ["started"] * 2 + ["completed"] * 2 + ["stopped"] * 2, events
        first, backup = job.seeds
        assert len(first.requests) == (job.size // BLOCK if case == "first-only" else 0)
        assert not set(first.requests).intersection(backup.requests), backup.requests
    elif case == "rotate":
        assert discoveries == 1 and drops == reclaimed == 0, row
        assert events == ["started", "completed", "stopped"], events
        assert [len(s.requests) for s in job.seeds] == [16, 0, 32, 17]
        assert len({block for s in job.seeds for block in s.requests}) == sum(blocks)
    else:
        initial = {"recover": ["started", "update"], "timeout": ["started", "started"]}.get(case, ["started"])
        assert events == initial + ["completed", "stopped"] and discoveries == len(initial), (row, events)
    assert all(s.connections == int(s.role != "spare") for s in job.seeds), (case, [s.connections for s in job.seeds])
    if case == "four":
        assert all(blocks), row
    if case == "dual":
        assert blocks[0] and blocks[1] and not any(blocks[2:]), row
    if case == "recover":
        first = job.seeds[0].requests[0]
        assert first not in job.seeds[1].requests and job.events[1][1] == BLOCK, (first, job.events)
    if case == "recover":
        assert drops >= 1 and reclaimed > 0, row
    if case == "stall":
        # With endgame enabled, backup rescues the stalled block with zero drops;
        # without endgame, the stalled peer times out and is reclaimed.
        assert (drops == 0 and reclaimed == 0) or (drops >= 1 and reclaimed > 0), row
    if case in ("mixed", "swap"):
        before, after = job.delivery[:job.half], job.delivery[job.half:]
        assert before.count("a") > before.count("b") > 0
        if case == "swap":
            assert after.count("b") > after.count("a") > 0
        else:
            assert after.count("a") > after.count("b") > 0
        print(case, "first a/b", before.count("a"), before.count("b"),
              "last a/b", after.count("a"), after.count("b"), flush=True)
    print("PASS", index, case, events, "peak", peak, "reclaimed", reclaimed,
          "sha256", hashlib.sha256(job.data).hexdigest()[:16], flush=True)


def exercise(cases, ipv6=False, tight=False):
    with tempfile.TemporaryDirectory() as folder, tracker(ipv6) as (server, base):
        root = Path(folder)
        args = [CLIENT, "--run_test=localSwarm", "--", "tight" if tight else "normal"]
        with ExitStack() as stack:
            for index, case in enumerate(cases):
                job = Job(root, index, case, base, tight)
                server.jobs.append(job)
                stack.callback(job.close)
                args.extend((job.url, job.mode))
                if case in ("reference", "reference6"):
                    from BitTorrentTransferTest import seeder
                    src = root / "seed"
                    src.mkdir()
                    (src / "source.bin").write_bytes(job.data)
                    start = seeder6 if case == "reference6" else seeder
                    stack.enter_context(start(src, job.prefix.with_suffix(".torrent"), server))
            proc = subprocess.run(args, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  timeout=24, text=True, errors="replace")
            assert not proc.returncode, (cases, proc.stdout)
        output = proc.stdout
        for job in server.jobs:
            verify(job, output, tight)
        peak = tuple(map(int, output.split("PEAK ")[1].splitlines()[0].split()))
        if cases in (["full-slot"], ["rotate"]):
            assert peak[1] == 1, (cases, peak)
        if len(cases) >= 3:
            assert peak == (2, 2, 8, 131072), (cases, output)
            if cases[-1] == "plain":
                assert output.index("RESULT 1 ") < output.index("ERROR 0 "), output
        print("BUDGET", cases, peak, "returned", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("These interop fixtures require Python assertions")
    if sys.argv[2] == "local":
        for scenario in ("plain", "extensions", "v6", "dual", "four", "mixed", "swap", "recover", "stall", "corrupt",
                         "no-pieces", "first-only", "full-slot", "rotate",
                         "invalid", "empty", "timeout", "tracker-cancel", "cancel", "write", "sync", "lost-ack"):
            exercise([scenario], ipv6=scenario in ("v6", "dual", "swap", "tracker-cancel"))
        exercise(["oversize"], tight=True)
        exercise(["cancel", "paced", "plain"], tight=True)
        exercise(["cancel", "cancel", "queued", "paced"], tight=True)
    else:
        exercise(["reference"])
        exercise(["reference6"], ipv6=True)
