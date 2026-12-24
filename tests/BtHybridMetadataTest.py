"""Hybrid magnet discovery, BEP 9 metadata and BEP 52 piece layers on loopback."""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import socket
import struct
import tempfile
import threading

from BtHybridTest import hybrid
from BtSwarmTest import tracker as routed_tracker
from BtV2MetadataTest import (BLOCK, DATA, LOAD, NATIVE, ONLY, PIECE, SMALL, Node, add, block,
                              check_block, child_of, closed, connect, data, digest, encode, engine,
                              expect, extension, free_port, hashes, hello, layers, listener, message,
                              peer, proof, read, remove, sample, seeding, serving, settings, status,
                              torrent, tracker, unchoke, verify, wait)
from BtV2SeedTest import identities


def magnet(meta, url=None, reverse=False):
    keys = ["xt=urn:btih:" + identities(meta)[0].hex(), "xt=urn:btmh:1220" + digest(meta).hex()]
    if reverse:
        keys.reverse()
    return "magnet:?" + "&".join(keys) + ("&tr=" + url if url else "")


def cache(folder, meta):
    return folder / (identities(meta)[0].hex() + ".torrent")


def finished(call, gid, folder, meta, url=None):
    s = wait(lambda: status(call, gid, "complete"), 10)
    assert s["btBackend"] == "native" and s["infoHash"] == identities(meta)[0].hex(), s
    assert not s.get("followedBy") and not s["files"]
    raw = cache(folder, meta).read_bytes()
    expected = {**meta, b"announce-list": [[url.encode()]]} if url else meta
    assert raw == encode(expected)
    assert int(s["totalLength"]) == int(s["completedLength"]) == len(raw)


@contextmanager
def offer(bridge, meta, upgrade, info=True):
    first, second = identities(meta)
    with bridge.accept()[0] as sock:
        sock.settimeout(7)
        h = read(sock, 68)
        assert h[28:48] == first and h[25] & 16 and h[27] & 16, h
        reply = bytearray(hello((second if upgrade else first).hex()))
        if info:
            reply[25] |= 16
        sock.sendall(reply)
        if info:
            expect(sock, extension(0, {b"m": {b"ut_metadata": 1}}))
            raw = encode(meta[b"info"])
            sock.sendall(extension(0, {b"m": {b"ut_metadata": 42}, b"metadata_size": len(raw)}))
            indices = range((len(raw) + BLOCK - 1) // BLOCK)
            for i in indices:
                expect(sock, message(0, i, 42))
            for i in reversed(indices):
                sock.sendall(data(raw, i))
        yield sock


class Routes:
    """Control the two tracker responses independently, including their order."""
    def __init__(self, first, second):
        self.events = {first: [], second: []}
        self.peers = set()
        self.errors = []
        self.hold = None
        self.gate = threading.Event()

    def announce(self, values, server):
        key = values["info_hash"][0].encode("latin1")
        event = values["event"][0]
        assert int(values["left"][0]) == BLOCK and values["downloaded"] == ["0"]
        self.events[key].append(event)
        if key == self.hold and event == "started":
            self.gate.wait(10)
        addr = socket.inet_aton("127.0.0.1") + struct.pack("!H", server.seed_port)
        return {b"interval": 120, b"peers": addr if key in self.peers else b""}


@contextmanager
def route(meta):
    job = Routes(*identities(meta))
    with routed_tracker(False) as (server, base), listener(server) as bridge:
        server.jobs.append(job)
        try:
            yield job, base + "/0", bridge
        finally:
            job.gate.set()
        assert not job.errors, job.errors


def fallback(root):
    folder = root / "same-address"
    meta = hybrid()
    meta[b"info"][b"extra"] = b"z" * (2 * BLOCK)
    first, second = identities(meta)
    with route(meta) as (job, url, bridge), engine(folder, NATIVE) as (call, _):
        job.peers.update((first, second))
        job.hold = second
        gid = call("addUri", [magnet(meta, url, reverse=True)], ONLY)
        with offer(bridge, meta, False) as sock:
            wait(lambda: job.events[second])
            closed(sock)  # No hash request on the v1 connection.
        assert not cache(folder, meta).exists()
        job.gate.set()
        with connect(bridge, meta, False) as sock:
            hashes(sock, layers(DATA), (2, 0, 4, 1))
        finished(call, gid, folder, meta, url)
        for events in job.events.values():
            assert events == ["started", "stopped"], job.events
    print("PASS v1-only metadata, direct v2 proofs at the same endpoint, both stopped", flush=True)


def replace_peer(root):
    folder = root / "proof"
    payload = sample(512 * BLOCK + 7)
    meta = torrent([payload], BLOCK, True)[0]
    tree = layers(payload)
    first, second = identities(meta)
    with route(meta) as (job, url, bridge), engine(folder, NATIVE) as (call, _):
        job.peers.update((first, second))
        job.hold = first
        gid = call("addUri", [magnet(meta, url)], ONLY)
        with connect(bridge, meta) as sock:
            hashes(sock, tree, (0, 0, 512, 9))
            hashes(sock, tree, (0, 512, 2, 9), "corrupt")
            closed(sock)
        assert not cache(folder, meta).exists()
        job.gate.set()
        with offer(bridge, meta, True, False) as sock:
            hashes(sock, tree, (0, 512, 2, 9))
        finished(call, gid, folder, meta, url)
    print("PASS corrupt proof, resume at piece 512 after upgrade", flush=True)


def lookup(root, host, direct):
    folder = root / ("v6" if host == "::1" else "v4")
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    meta = hybrid(DATA if direct else SMALL)
    first, second = identities(meta)
    with Node(host) as node, socket.socket(family) as bridge, engine(folder, *settings(node)) as (call, _):
        bridge.bind((host, 0))
        bridge.listen()
        bridge.settimeout(10)
        node.peers[second if direct else first] = (socket.inet_pton(family, host) +
                                                  struct.pack("!H", bridge.getsockname()[1]))
        node.held.add(first if direct else second)
        gid = call("addUri", [magnet(meta)], ONLY)
        with connect(bridge, meta) if direct else offer(bridge, meta, False) as sock:
            wait(lambda: node.pending)
            if direct:
                hashes(sock, layers(DATA), (2, 0, 4, 1))
            else:
                closed(sock)
        finished(call, gid, folder, meta)
        assert sorted(q[0] for q in node.queries) == sorted((first, second)) and not node.announces
    print("PASS DHT both lookups, one stalled, no announce", host, flush=True)


def cached(root):
    folder = root / "partial-cache"
    meta = torrent([DATA, SMALL, DATA[:-1], DATA, b""], PIECE, True)[0]
    first, second = identities(meta)
    tree = layers(DATA)
    keep = dict(meta[b"piece layers"])
    del keep[tree[-1][0]]
    assert len(keep) == 1
    path = cache(folder, meta)
    with route(meta) as (job, url, bridge):
        job.peers.add(first)
        old = encode({**meta, b"piece layers": keep, b"announce": url.encode()})
        with engine(folder, NATIVE) as (call, _):
            path.write_bytes(old)
            gid = call("addUri", [magnet(meta)], {**LOAD, "pause-metadata": "true"})
            with offer(bridge, meta, True, False) as sock:
                hashes(sock, tree, (2, 0, 4, 1), "hold")
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"), 6)
                closed(sock)
            call("saveSession")
            assert path.read_bytes() == old
        path.unlink()
        with engine(folder, NATIVE, restore=(gid,)) as (call, _):
            s = status(call, gid, "paused")
            assert s["btBackend"] == "native" and not s["files"] and s["completedLength"] == "0", s
            call("unpause", gid)
            with offer(bridge, meta, True, False) as sock:
                hashes(sock, tree, (2, 0, 4, 1))
            child = child_of(call, gid, first.hex(), "native")
            assert len(status(call, child, "paused")["files"]) == 5 and not path.exists()
            remove(call, child)
        assert job.events[second], job.events
    print("PASS partial cache, shared roots, padding, pause and restart, no redundant info", flush=True)


def invalid(root, case):
    folder = root / case
    meta = torrent([DATA], PIECE, case != "shape")[0]
    first, second = identities(meta)
    with route(meta) as (job, url, bridge), engine(folder, NATIVE, "--bt-stop-timeout=2") as (call, proc):
        uri = magnet(meta, url)
        if case != "shape":
            key = first if case == "sha1" else digest(meta)
            wrong = key[:-1] + bytes([key[-1] ^ 1])
            uri = uri.replace(key.hex(), wrong.hex())
            if case == "sha1":
                job.events[wrong] = []
        job.peers.add(second)
        gid = call("addUri", [uri], ONLY)
        with connect(bridge, meta) as sock:
            closed(sock)  # Reject before requesting any piece layer.
        result = wait(lambda: (s := call("tellStatus", gid))["status"] == "error" and s, 7)
        assert result["btBackend"] == "native" and result["completedLength"] == "0", result
        assert not result.get("followedBy") and not list(folder.glob("*.torrent"))
        call("shutdown")
        assert proc.wait(12) == int(result["errorCode"])
    print("PASS rejected mismatched", case, flush=True)


def remove_pending(root):
    folder = root / "remove"
    meta = hybrid()
    first, second = identities(meta)
    with route(meta) as (job, url, bridge), engine(folder, NATIVE) as (call, _):
        job.hold = first
        job.peers.add(second)
        gid = call("addUri", [magnet(meta, url)], ONLY)
        with connect(bridge, meta) as sock:
            hashes(sock, layers(DATA), (2, 0, 4, 1), "hold")
            wait(lambda: job.events[first])
            remove(call, gid)
            closed(sock)
        assert not cache(folder, meta).exists()
        assert job.events[first] == ["started"] and job.events[second] == ["started", "stopped"]
    print("PASS remove with a stalled tracker and an outstanding proof", flush=True)


def interop(root, backend):
    src, dest = root / (backend + "-seed"), root / backend
    src.mkdir()
    (src / "a").write_bytes(DATA)
    seed_port = free_port()
    with tracker() as (server, url), engine(src, "--bt-backend=" + backend,
                                            "--check-integrity=true", listen=seed_port) as (seed, _):
        server.seed_port = seed_port
        meta = hybrid()
        server.only_hash = identities(meta)[1]
        gid = add(seed, {**meta, b"announce": url.encode()})
        wait(lambda: seeding(seed, gid))
        assert status(seed, gid)["btBackend"] == backend
        port = free_port()
        with engine(dest, NATIVE, listen=port) as (call, _):
            parent = call("addUri", [magnet(meta, url)], {"pause-metadata": "true", "bt-save-metadata": "true"})
            child = child_of(call, parent, identities(meta)[0].hex(), "native")
            assert status(call, parent, "complete")["btBackend"] == "native"
            assert cache(dest, meta).read_bytes() == encode({**meta, b"announce-list": [[url.encode()]]})
            call("unpause", child)
            serving(call, child, len(DATA))
            verify(dest / "a", DATA)
            started = [r[1] for r in server.history if r[0] == port and r[3] == "started"]
            assert all(started.count(key) == 2 for key in identities(meta)), server.history
            with peer(port, meta, mode="upgrade", host="::1") as reader:
                proof(reader, layers(DATA), (2, 0, 4, 1))
                unchoke(reader)
                check_block(reader, block(2, 0, 7), DATA[-7:])
            remove(call, child)
        remove(seed, gid)
    print("PASS", backend, "to native hybrid parent, v2-only child source and seeding", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        fallback(root)
        replace_peer(root)
        lookup(root, "127.0.0.1", False)
        lookup(root, "::1", True)
        cached(root)
        remove_pending(root)
        for case in ("sha1", "sha256", "shape"):
            invalid(root, case)
        for backend in ("native", "libtorrent"):
            interop(root, backend)
