"""Local native BT backend with real UDP KRPC and independent TCP peers."""
import base64
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
from unittest.mock import patch

from BitTorrentTransferTest import free_port, wait
from BtBackendTest import Download, NATIVE, Seed, engine, status, tracker, verify
from BtResumeTest import seeding
from TorrentTest import encode


class Node:
    def __init__(self, host="127.0.0.1"):
        self.host = host
        self.v6 = ":" in host
        self.sock = socket.socket(socket.AF_INET6 if self.v6 else socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, 0))
        self.sock.settimeout(.1)
        self.port = self.sock.getsockname()[1]
        self.node_id = (b"6" if self.v6 else b"4") * 20
        self.pings, self.queries, self.announces, self.errors = [], [], [], []
        self.peers, self.held, self.pending = {}, set(), {}
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.done.set()
        self.thread.join(3)
        self.sock.close()
        assert not self.thread.is_alive() and not self.errors, self.errors

    def release(self, digest):
        self.held.discard(digest)
        packet, addr = self.pending.pop(digest)
        self.sock.sendto(packet, addr)

    def run(self):
        try:
            while not self.done.is_set():
                try:
                    raw, addr = self.sock.recvfrom(2048)
                except (TimeoutError, ConnectionResetError):
                    continue
                assert addr[0] == self.host and len(raw) <= 1024
                assert b"2:roi1e" not in raw
                tx = re.search(rb"1:t4:(.{4})1:y1:qe$", raw, re.S)[1]
                method = re.search(rb"1:q\d+:([a-z_]+)", raw)[1]
                sender = re.search(rb"2:id20:(.{20})", raw, re.S)[1]
                response = {b"id": self.node_id}
                key = b"nodes6" if self.v6 else b"nodes"
                if method == b"ping":
                    self.pings.append((addr[1], sender))
                elif method == b"find_node":
                    response[key] = b""
                else:
                    digest = re.search(rb"9:info_hash20:(.{20})", raw, re.S)[1]
                    token = b"n\0" + digest[:4]
                    if method == b"get_peers":
                        self.queries.append((digest, addr[1]))
                        response[b"token"] = token
                        response[key] = b""
                        if digest in self.peers:
                            response[b"values"] = [self.peers[digest]]
                    else:
                        assert method == b"announce_peer" and b"5:token6:" + token in raw
                        assert b"12:implied_porti0e" in raw
                        self.announces.append((digest, int(re.search(rb"4:porti(\d+)e", raw)[1])))
                packet = encode({b"t": tx, b"y": b"r", b"r": response})
                if method == b"get_peers" and digest in self.held:
                    self.pending[digest] = packet, addr
                else:
                    self.sock.sendto(packet, addr)
        except Exception as exc:
            self.errors.append(repr(exc))


class Task(Download):
    def __init__(self, folder, server, base, host="127.0.0.1", private=False):
        super().__init__(folder, len(server.jobs), "empty", base, False)
        server.jobs.append(self)
        self.name = f"payload{self.index}.bin"
        pieces = b"".join(hashlib.sha1(self.data[i:i+self.size]).digest()
                          for i in range(0, len(self.data), self.size))
        self.info = {b"name": self.name.encode(), b"length": len(self.data),
                     b"piece length": self.size, b"pieces": pieces}
        if private:
            self.info[b"private"] = 1
        self.digest = hashlib.sha1(encode(self.info)).digest()
        self.peer_id = b"P" * 20
        self.seeds.append(Seed(self, host, "plain"))
        self.gate = threading.Event()
        self.gate.set()
        self.started.clear()
        self.mode = "empty"

    def announce(self, values, server):
        result = super().announce(values, server)
        if values.get("event") == ["started"]:
            self.started.set()
            self.gate.wait(12)
        if self.mode == "fail":
            return {b"failure reason": b"no peers"}
        return result if self.mode == "tracker" else {b"interval": 60, b"peers": b""}

    def add(self, call, nodes=None, **opts):
        data = {b"announce": self.url.encode(), b"info": self.info}
        if nodes:
            data[b"nodes"] = nodes
        raw = base64.b64encode(encode(data)).decode()
        gid = call("addTorrent", raw, [], opts)
        assert call("tellStatus", gid, ["btBackend"]) == {"btBackend": "native"}
        return gid

    def finish(self, call, gid, folder):
        wait(lambda: status(call, gid, "complete"), 8)
        verify(folder / self.name, self.data)
        assert self.seeds[0].requests

    def close(self):
        self.gate.set()
        super().close()


@contextmanager
def jobs(root):
    root.mkdir()
    with tracker(False) as (server, base):
        try:
            yield lambda *args, **kwargs: Task(root, server, base, *args, **kwargs)
        finally:
            for task in server.jobs:
                task.close()


def settings(*nodes, ipv4=False):
    flags = [*NATIVE, "--peer-id-prefix=" + "P" * 20, "--dht-file-path=routes.dat",
             "--dht-file-path6=routes6.dat", "--dht-message-timeout=10",
             "--bt-tracker-timeout=15", "--bt-tracker-connect-timeout=15"]
    if ipv4 or any(not n.v6 for n in nodes):
        flags.append("--enable-dht=true")
    if any(n.v6 for n in nodes):
        flags.extend(["--enable-dht6=true", "--dht-listen-addr6=::1"])
    for node in nodes:
        flags.append(f"--dht-entry-point6=[::1]:{node.port}" if node.v6 else
                     f"--dht-entry-point=127.0.0.1:{node.port}")
    return flags


def dual(root):
    folder = root / "dual"
    with jobs(folder) as create, Node() as v4, Node("::1") as v6:
        a, b, private = create(), create("::1"), create(private=True)
        private.mode = "tracker"
        v4.peers[a.digest] = a.seeds[0].address
        v6.peers[b.digest] = b.seeds[0].address
        a.gate.clear()
        tcp = free_port()
        with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as one,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as two):
            # Match the native wildcard bind. Keep the higher (first tried) port busy.
            for sock in (one, two):
                sock.bind(("0.0.0.0", 0))
            available, occupied = sorted((one, two), key=lambda s: s.getsockname()[1])
            busy, udp = occupied.getsockname()[1], available.getsockname()[1]
            available.close()
            while udp == tcp:
                tcp = free_port()
            with engine(folder, *settings(v4, v6), f"--dht-listen-port={busy},{udp}", listen=tcp) as (call, _):
                private.finish(call, private.add(call), folder)
                assert not v4.pings and not v6.pings
                ga = a.add(call, **{"seed-time": "1"})
                gb = b.add(call)
                assert a.started.wait(4)
                wait(lambda: seeding(call, ga), 7)
                assert not a.gate.is_set() and a.seeds[0].requests
                a.gate.set()
                b.finish(call, gb, folder)
                verify(folder / a.name, a.data)
                for node in (v4, v6):
                    assert len(node.pings) == 1 and node.pings[0][0] == udp, node.pings
                    assert sorted(node.queries) == sorted([(a.digest, udp), (b.digest, udp)])
                    assert sorted(node.announces) == sorted([(a.digest, tcp), (b.digest, tcp)])
                call("pause", ga)
                wait(lambda: status(call, ga, "paused"))
        for node, name in ((v4, "routes.dat"), (v6, "routes6.dat")):
            raw = (folder / name).read_bytes()
            assert raw[24:44] == node.pings[0][1] and raw[88:108] == node.node_id
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
            check.bind(("0.0.0.0", udp))


def cached(root):
    folder = root / "cache"
    with jobs(folder) as create, Node() as node:
        first, second = create(), create()
        node.peers[first.digest] = first.seeds[0].address
        node.peers[second.digest] = second.seeds[0].address
        with engine(folder, *settings(ipv4=True)) as (call, _):
            gid = first.add(call, nodes=[[node.host.encode(), node.port]])
            first.finish(call, gid, folder)
        assert node.pings and node.announces
        with engine(folder, *settings(ipv4=True)) as (call, _):
            second.finish(call, second.add(call), folder)
        assert len(node.pings) == 2 and node.pings[0][1] == node.pings[1][1]


def cancel(root):
    folder = root / "cancel"
    with jobs(folder) as create, Node() as node:
        a, b, c = create(), create(), create()
        node.held.update([a.digest, b.digest, c.digest])
        for job in (a, b, c):
            node.peers[job.digest] = job.seeds[0].address
        with engine(folder, *settings(node)) as (call, _):
            ga, gb, gc = a.add(call), b.add(call), c.add(call)
            wait(lambda: len(node.pending) == 3, 6)
            call("pause", ga)
            call("remove", gc)
            wait(lambda: status(call, ga, "paused") and status(call, gc, "removed"), 5)
            node.release(b.digest)
            node.release(a.digest)
            node.release(c.digest)
            b.finish(call, gb, folder)
            assert [key for key, _ in node.announces] == [b.digest], node.announces
            assert not a.seeds[0].connections and not c.seeds[0].connections
            call("unpause", ga)
            a.finish(call, ga, folder)
            assert [key for key, _ in node.announces] == [b.digest, a.digest]


def fallback(root):
    folder = root / "failure"
    with jobs(folder) as create, Node() as node:
        a, b = create(), create()
        a.mode = "tracker"
        a.gate.clear()
        node.held.update([a.digest, b.digest])
        b.mode = "fail"
        node.peers[b.digest] = b.seeds[0].address
        with engine(folder, *settings(node)) as (call, _):
            ga = a.add(call)
            wait(lambda: a.digest in node.pending)
            a.gate.set()
            a.finish(call, ga, folder)
            gb = b.add(call)
            wait(lambda: b.digest in node.pending and len(b.events) >= 3, 7)
            node.release(b.digest)
            b.finish(call, gb, folder)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
            busy.bind(("0.0.0.0", 0))
            c = create()
            c.mode = "tracker"
            with engine(folder, *settings(node), f"--dht-listen-port={busy.getsockname()[1]}") as (call, _):
                c.finish(call, c.add(call), folder)


def seed_only(root):
    folder = root / "seed"
    with jobs(folder) as create, Node("::1") as node, Node("::1") as unused:
        job, private = create("::1"), create(private=True)
        private.mode = "tracker"
        (folder / job.name).write_bytes(job.data)
        node.peers[job.digest] = job.seeds[0].address
        flags = [s for s in settings(node) if not s.startswith("--dht-file-path")]
        cache = folder / "cache"
        tcp = free_port()
        with patch.dict(os.environ, LOCALAPPDATA=str(cache), XDG_CACHE_HOME=str(cache)):
            with engine(folder, *flags, "--check-integrity=true", listen=tcp) as (call, _):
                gid = job.add(call, nodes=[[unused.host.encode(), unused.port]], **{"seed-time": "1"})
                wait(lambda: seeding(call, gid) and node.announces)
                assert node.announces == [(job.digest, tcp)]
                private.finish(call, private.add(call), folder)
                assert [key for key, _ in node.queries] == [job.digest]
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"))
            assert not job.seeds[0].connections and not unused.pings
        routes = cache / "aria2-next"
        assert not (routes / "dht6.dat").exists()
        saved = routes / "native-dht6.dat"
        assert saved.read_bytes()[88:108] == node.node_id
        before = saved.read_bytes()
        explicit = routes / "dht6.dat"
        with patch.dict(os.environ, LOCALAPPDATA=str(cache), XDG_CACHE_HOME=str(cache)):
            other = create("::1")
            node.peers[other.digest] = other.seeds[0].address
            with engine(folder, *flags, f"--dht-file-path6={explicit}") as (call, _):
                other.finish(call, other.add(call), folder)
        assert saved.read_bytes() == before and explicit.read_bytes()[88:108] == node.node_id


def no_listener(root):
    folder = root / "no-listener"
    with jobs(folder) as create, Node() as node, socket.socket() as taken:
        taken.bind(("0.0.0.0", 0))
        taken.listen()
        job = create()
        node.peers[job.digest] = job.seeds[0].address
        with engine(folder, *settings(node), listen=taken.getsockname()[1]) as (call, _):
            job.finish(call, job.add(call), folder)
        assert node.queries and not node.announces


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        for case in (dual, cached, cancel, fallback, no_listener, seed_only):
            if not sys.argv[3:] or case.__name__ in sys.argv[3:]:
                print(case.__name__, flush=True)
                case(Path(tmp))
