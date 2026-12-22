"""End-to-end BEP 15 announces using loopback datagrams and independent TCP peers."""
from contextlib import contextmanager
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time

from BtBackendTest import (BLOCK, MeteredSeed, NATIVE, announce_list, engine, free_port,
                           resume, source, status, verify, wait)
from BtContinueTest import block, peer


class Tracker:
    def __init__(self, sock, job, host, case):
        self.sock, self.job, self.case = sock, job, case
        self.path = "/announce/" + "p" * 260 + "?auth=a%2Bb&x=1"
        self.url = f"udp://{host}:{sock.getsockname()[1]}{self.path}"
        self.connects, self.announces, self.uploads = [], [], []
        self.events = []
        self.identity = None
        self.reported_upload = threading.Event()
        self.stop = threading.Event()

    def serve(self):
        try:
            while not self.stop.is_set():
                try:
                    data, src = self.sock.recvfrom(65536)
                except TimeoutError:
                    continue
                self.handle(data, src)
        except Exception as error:
            self.job.errors.append(repr(error))

    def handle(self, data, src):
        token, action, tx = struct.unpack_from("!QII", data)
        now = time.monotonic()
        if action == 0:
            assert len(data) == 16 and token == 0x41727101980, data
            self.connects.append((now, src, tx))
            if self.case == "silent" or (self.case == "retry" and len(self.connects) == 1):
                return
            if self.case == "error":
                self.sock.sendto(struct.pack("!II", 3, tx) + b"unavailable", src)
                return
            self.token = (1 << 63) + len(self.connects)
            self.sock.sendto(struct.pack("!IIQ", 0, tx, self.token), src)
            return

        assert action == 1 and token == self.token and src == self.connects[-1][1]
        digest, ident, down, left, up, event, ip, key, want, port = struct.unpack_from(
            "!20s20sQQQIIIIH", data, 16)
        assert digest == self.job.digest and event < 4 and ip == 0 and want == 64 and port
        if self.identity is None:
            self.identity = ident, key, port
        assert self.identity == (ident, key, port)
        self.job.peer_id = ident
        path = self.path.encode()
        expected = b"".join(bytes((2, len(path[i:i+255]))) + path[i:i+255]
                            for i in range(0, len(path), 255))
        assert data[98:] == expected, data[98:]
        self.announces.append((now, src, tx))
        name = ("update", "completed", "started", "stopped")[event]
        self.events.append((name, down, left))
        if self.case == "primary" and name == "update":
            self.sock.sendto(struct.pack("!II", 3, tx), src)
            return
        if self.case in ("primary", "backup") and name in ("completed", "stopped"):
            return
        if self.case == "hold" or (self.case == "retry" and len(self.announces) == 1):
            return
        if self.case == "noise":
            # Old transaction, unrelated action and a matching reply from a different port.
            self.sock.sendto(b"x", src)
            self.sock.sendto(struct.pack("!II", 3, tx ^ 1), src)
            self.sock.sendto(struct.pack("!IIQ", 0, tx, self.token), src)
            with socket.socket(self.sock.family, socket.SOCK_DGRAM) as other:
                other.bind((self.sock.getsockname()[0], 0))
                other.sendto(struct.pack("!II", 3, tx), src)
        interval = 61 if self.case == "expiry" else 1
        response = struct.pack("!IIIII", 1, tx, interval, 0, 1)
        if self.case == "malformed":
            self.sock.sendto(response + b"x", src)
            return
        self.uploads.append(up)
        self.job.events.append((name, down, left))
        peers = b"".join(s.address for s in self.job.seeds if s.family == self.sock.family)
        self.sock.sendto(response + peers, src)
        if name == "update" and up == BLOCK:
            self.reported_upload.set()


@contextmanager
def tracker(job, case="normal", host="127.0.0.1"):
    v6 = host == "::1"
    with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("::1" if v6 else "127.0.0.1", 0))
        sock.settimeout(.1)
        server = Tracker(sock, job, "[::1]" if v6 else host, case)
        thread = threading.Thread(target=server.serve, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.stop.set()
            thread.join(3)
            assert not thread.is_alive()


def add(job, call, *servers):
    announce_list(job, [[server.url] for server in servers])
    gid = job.add(call)
    assert call("tellStatus", gid, ["btBackend"]) == {"btBackend": "native"}
    return gid


def transfer(root, case, host="127.0.0.1"):
    folder = root / case
    with source(folder, "v6" if host == "::1" else "plain") as job, tracker(job, case, host) as srv:
        seconds = 45 if case == "retry" else 4
        with engine(folder, *NATIVE, f"--bt-tracker-timeout={seconds}") as (call, _):
            gid = add(job, call, srv)
            wait(lambda: status(call, gid, "complete"), 43 if case == "retry" else 10)
            job.check_transfer(len(job.data))
            verify(folder / "source.bin", job.data)
            assert len(srv.announces) == len(job.events) + int(case == "retry")
            assert not any(srv.uploads)
            if case == "retry":
                for attempts in (srv.connects, srv.announces):
                    assert attempts[1][0] - attempts[0][0] >= 14.9, attempts
                    assert attempts[0][1:] == attempts[1][1:], attempts
            else:
                assert len(srv.connects) == 1
            print("UDP", case, job.events, flush=True)


def tiers(root):
    folder = root / "tiers"
    with source(folder) as job, tracker(job, "error") as failed, tracker(job, "malformed") as bad, \
            tracker(job, "silent") as lost, tracker(job) as good:
        with engine(folder, *NATIVE, "--bt-tracker-timeout=1") as (call, _):
            gid = add(job, call, failed, bad, lost, good)
            wait(lambda: status(call, gid, "complete"), 8)
            verify(folder / "source.bin", job.data)
            job.check_transfer(len(job.data))
            assert failed.connects and not failed.announces
            assert bad.announces and bad.identity == good.identity
            assert lost.connects and good.connects[0][0] - lost.connects[0][0] >= .9
            assert len(good.announces) == len(job.events)
            print("UDP error, malformed reply, timeout and tier fallback", flush=True)


def lost_acks(root):
    # Register with two trackers via a failed refresh. Both then ignore the
    # final events, exercising the shared deadline and concurrent timer expiry.
    folder = root / "lost-acks"
    with source(folder, "empty") as job, tracker(job, "primary") as a, tracker(job, "backup", "::1") as b:
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        with engine(folder, *NATIVE, "--bt-tracker-timeout=40") as (call, _):
            gid = add(job, call, a, b)
            wait(lambda: seed.requests and b.events, 6)
            assert a.identity == b.identity
            seed.commands.put("finish")
            wait(lambda: status(call, gid, "complete"), 6)
            size = len(job.data)
            for server in (a, b):
                assert server.events[0] == ("started", 0, size)
                assert server.events[-2:] == [("completed", size, 0), ("stopped", size, 0)], server.events
            verify(folder / "source.bin", job.data)
            print("UDP completed and stopped despite lost replies on both tiers", flush=True)


def cancel(root, action, case):
    folder = root / action
    with source(folder) as job, tracker(job, case) as stalled, tracker(job) as backup:
        with engine(folder, *NATIVE, "--bt-tracker-timeout=40") as (call, _):
            gid = add(job, call, stalled, backup)
            wait(lambda: stalled.connects if case == "silent" else stalled.announces, 5)
            call(action, gid)
            wait(lambda: status(call, gid, "paused" if action == "pause" else "removed"), 3)
            assert not backup.connects and not job.events
            print("UDP", case, action, flush=True)


def handoff(root, case):
    folder = root / case
    port = free_port()
    with source(folder, "empty") as job, tracker(job, case) as srv:
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        size = len(job.data)
        with engine(folder, "--bt-backend=native", "--seed-time=2", listen=port) as (call, _):
            gid = add(job, call, srv)
            wait(lambda: seed.requests, 6)
            assert srv.identity[2] == port
            if case != "expiry":
                seed.commands.put("block")
                wait(lambda: ("update", BLOCK, size) in job.events, 6)
            seed.commands.put("finish")
            wait(lambda: resume.seeding(call, gid), 8)
            with peer(port, job.digest.hex()) as sock:
                block(sock, job.data)
            # The 61 s interval exceeds the RPC idle timeout. Verify that the
            # task keeps seeding while waiting for the real tracker clock.
            def uploaded():
                assert resume.seeding(call, gid)
                return srv.reported_upload.wait(3)

            wait(uploaded, 70 if case == "expiry" else 6)
            assert resume.seeding(call, gid)
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            assert job.events[0] == ("started", 0, size)
            assert job.events.count(("completed", size, 0)) == 1
            completed = job.events.index(("completed", size, 0))
            assert job.events[-1] == ("stopped", size, 0) and srv.uploads[-1] == BLOCK
            assert job.events[completed+1:-1] and all(
                e == ("update", size, 0) for e in job.events[completed+1:-1]), job.events
            assert len(srv.announces) == len(job.events)
            if case == "expiry":
                assert len(srv.connects) == 2 and srv.connects[1][0] - srv.connects[0][0] >= 60
            else:
                assert len(srv.connects) == 1
            verify(folder / "source.bin", job.data)
            print("UDP", case, job.events, srv.uploads, flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cases = [(transfer, "noise"), (transfer, "ipv6", "::1"), (transfer, "domain", "localhost"),
                 (tiers,), (lost_acks,), (cancel, "pause", "silent"), (cancel, "remove", "hold"),
                 (handoff, "seed"), (transfer, "retry"), (handoff, "expiry")]
        for func, *args in cases:
            if not sys.argv[3:] or (args[0] if args else func.__name__) in sys.argv[3:]:
                func(root, *args)
