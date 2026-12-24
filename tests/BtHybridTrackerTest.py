"""Hybrid content discovery. All trackers, seeders and clients use loopback."""
from contextlib import contextmanager
from pathlib import Path
import select
import socket
import struct
import tempfile
import threading
from types import SimpleNamespace

from BtHybridTest import (BLOCK, PIECE, SMALL, add, engine, free_port, hybrid, read, remove,
                          sample, serving, status, torrent, verify, wait)
from BtHttpsTrackerTest import certificate, secure
from BtSwarmTest import tracker
from BtUdpTrackerTest import tracker as udp_tracker
from BtV2BackendTest import NATIVE, frame, hello, packet, send, source
from BtV2SeedTest import block, check_block, identities, peer, unchoke
from BtV2SwarmTest import outgoing


class Swarms:
    def __init__(self, meta):
        self.keys = identities(meta)
        self.records = [[], []]
        self.endpoints = [b"", b""]
        self.intervals = [60, 60]
        self.hold = set()
        self.on_update = set()
        self.completion = None
        self.gate = threading.Event()
        self.errors = []
        self.ids = set()

    def announce(self, values, server):
        route = self.keys.index(values["info_hash"][0].encode("latin1"))
        event = values.get("event", ["update"])[0]
        self.ids.add((int(values["port"][0]), values["peer_id"][0].encode("latin1")))
        down, left, up = (int(values[k][0]) for k in ("downloaded", "left", "uploaded"))
        self.records[route].append((event, down, left, up))
        if (route, event) in self.hold:
            self.gate.wait(15)
        address = self.endpoints[route]
        if event == "started" and route in self.on_update:
            address = b""
        interval = self.intervals[route]
        if event == "completed" and self.completion:
            # Both requests must be outstanding before either reply can schedule a refresh.
            self.completion.wait(5)
            interval = 1
        field = b"peers6" if len(address) == 18 else b"peers"
        return {b"interval": interval, field: address}

    def events(self, index):
        return [r[0] for r in self.records[index]]

    def check(self, index, events):
        assert [e for e in self.events(index) if e != "update"] == events, self.records
        assert len(self.ids) == 1 and not self.errors, (self.ids, self.errors)


@contextmanager
def bridge(host="127.0.0.1"):
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    with socket.socket(family) as sock:
        sock.bind((host, 0))
        sock.listen()
        sock.settimeout(7)
        yield sock, socket.inet_pton(family, host) + struct.pack("!H", sock.getsockname()[1])


@contextmanager
def routes(meta):
    job = Swarms(meta)
    with tracker(False) as (server, base):
        server.jobs.append(job)
        meta[b"announce"] = (base + "/0").encode()
        try:
            yield job
        finally:
            job.gate.set()
    assert not job.errors, job.errors


def stalled(root, active):
    meta = hybrid(SMALL)
    folder = root / f"stalled-{active}"
    slow = 1 - active
    with routes(meta) as job, bridge("::1" if active else "127.0.0.1") as (sock, address), \
            engine(folder, NATIVE, "--seed-time=0", "--bt-tracker-timeout=20") as (call, _):
        job.endpoints[active] = address
        job.hold.add((slow, "started"))
        gid = add(call, meta)
        wait(lambda: all(job.records), 5)
        connection = source if active else outgoing
        with connection(sock, meta, b"\x80") as writer:
            send(writer, {0: SMALL})
        result = wait(lambda: status(call, gid, "complete"), 5)
        assert result["btBackend"] == "native" and result["infoHash"] == job.keys[0].hex()
        verify(folder / "a", SMALL)
        job.check(active, ["started", "completed", "stopped"])
        job.check(slow, ["started"])
    print("PASS independent progress and retirement with stalled route", slow, flush=True)


def duplicate(root, first, reject):
    meta = hybrid(SMALL)
    folder = root / f"duplicate-{first}-{reject}"
    with routes(meta) as job, bridge() as (sock, address), \
            engine(folder, NATIVE, "--seed-time=0") as (call, _):
        job.endpoints = [address, address]
        job.hold.add((1 - first, "started"))
        job.intervals[1 - first] = 1
        gid = add(call, meta)
        with sock.accept()[0] as conn:
            conn.settimeout(5)
            msg = read(conn, 68)
            assert msg[28:48] == job.keys[first] and bool(msg[27] & 16) == (first == 0)
            job.gate.set()
            # A periodic update proves both recommendations have been processed.
            wait(lambda: "update" in job.events(1 - first), 6)
            assert not select.select([sock], [], [], .1)[0]
            if not reject:
                conn.sendall(hello(job.keys[first].hex()))
                assert packet(conn) == b"\x02"
                conn.sendall(frame(5, b"\x80") + frame(1))
                send(conn, {0: SMALL})
        if reject:
            other = outgoing if first else source
            with other(sock, meta, b"\x80") as writer:
                send(writer, {0: SMALL})
        wait(lambda: status(call, gid, "complete"), 6)
        verify(folder / "a", SMALL)
        assert not select.select([sock], [], [], .1)[0]
        for index in range(2):
            job.check(index, ["started", "completed", "stopped"])
    print("PASS shared address, first route", first, "rejected", reject, flush=True)


def handoff(root, partial):
    folder = root / ("partial" if partial else "full")
    port = free_port()
    data = sample(PIECE)
    meta = torrent([data, SMALL] if partial else [data], PIECE, True)[0]
    left = len(SMALL) if partial else 0
    with routes(meta) as job, bridge() as (sock, address), \
            engine(folder, NATIVE, listen=port) as (call, _):
        job.endpoints[1] = address
        job.intervals = [1, 2]
        gid = add(call, meta, **({"select-file": "1"} if partial else {}))
        with source(sock, meta, b"\x80") as writer:
            wait(lambda: "update" in job.events(0), 6)
            send(writer, {0: data})
        serving(call, gid, PIECE)
        if partial:
            assert not (folder / "root/b").exists()
        verify(folder / ("root/a" if partial else "a"), data)
        with peer(port, meta, bits=b"\x80") as reader:
            unchoke(reader)
            check_block(reader, block(0), data[:BLOCK])
        wait(lambda: all(("update", PIECE, left, BLOCK) in r for r in job.records), 7)
        remove(call, gid)
        for index in range(2):
            job.check(index, ["started", "stopped"] if partial else
                      ["started", "completed", "stopped"])
            assert job.records[index][-1] == ("stopped", PIECE, left, BLOCK), job.records
        assert next(iter(job.ids))[0] == port
    print("PASS download to seed, per-swarm updates and shared counters, partial", partial, flush=True)


def rediscover(root):
    meta = hybrid(SMALL)
    folder = root / "rediscover"
    with routes(meta) as job, bridge() as (sock, address), engine(folder, NATIVE) as (call, _):
        job.endpoints[1] = address
        job.on_update.add(1)
        job.intervals[1] = 0
        job.completion = threading.Barrier(2)
        gid = add(call, meta)
        with source(sock, meta, b"\x80") as writer:
            assert job.events(0) == ["started"] and job.events(1) == ["started", "update"]
            send(writer, {0: SMALL})
        serving(call, gid, len(SMALL))
        # Without the completed replies, neither initial interval allows a refresh here.
        wait(lambda: all(("update", len(SMALL), 0, 0) in r for r in job.records), 6)
        remove(call, gid)
        for index in range(2):
            job.check(index, ["started", "completed", "stopped"])
    print("PASS independent rediscovery and overlapping completion acknowledgements", flush=True)


def cancel(root, action):
    meta = hybrid(SMALL)
    with routes(meta) as job, engine(root / action, NATIVE, "--bt-tracker-timeout=25") as (call, _):
        job.hold = {(0, "started"), (1, "started")}
        gid = add(call, meta)
        wait(lambda: all(job.records), 6)
        call(action, gid)
        wait(lambda: status(call, gid, "paused" if action == "pause" else "removed"), 5)
        for index in range(2):
            job.check(index, ["started"])
    print("PASS cancel two pending registrations", action, flush=True)


def mixed(root):
    folder = root / "mixed"
    pair = certificate(root, "local", "IP:127.0.0.1")
    meta = hybrid(SMALL)
    job = Swarms(meta)
    with bridge() as (idle, primary), bridge("::1") as (sock, address), \
            secure(job, pair) as tls, engine(folder, NATIVE, "--seed-time=0",
                                            f"--ca-certificate={pair[0]}") as (call, _):
        # HTTPS supplies a v1 peer. Only v2 needs the next tier, a UDP tracker.
        job.endpoints[0] = primary
        seed = SimpleNamespace(family=socket.AF_INET6, address=address)
        udp = SimpleNamespace(errors=[], events=[], digest=job.keys[1], seeds=[seed])
        with udp_tracker(udp, host="::1") as backup:
            meta[b"announce-list"] = [[tls.url.encode()], [backup.url.encode()]]
            gid = add(call, meta)
            with idle.accept()[0] as conn, source(sock, meta, b"\x80") as writer:
                conn.settimeout(6)
                assert read(conn, 68)[28:48] == job.keys[0]
                send(writer, {0: SMALL})
                wait(lambda: status(call, gid, "complete"), 6)
            verify(folder / "a", SMALL)
            for index in range(2):
                job.check(index, ["started", "completed", "stopped"])
            assert not udp.errors and not tls.failures, (udp.errors, tls.failures)
            assert [e for e, _, _ in udp.events if e != "update"] == ["started", "completed", "stopped"]
            assert (backup.identity[2], backup.identity[0]) in job.ids
    print("PASS independent HTTPS to IPv6 UDP tier fallback", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for index in range(2):
            stalled(root, index)
            duplicate(root, index, True)
        duplicate(root, 0, False)
        rediscover(root)
        for partial in (False, True):
            handoff(root, partial)
        for action in ("pause", "remove"):
            cancel(root, action)
        mixed(root)
