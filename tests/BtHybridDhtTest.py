"""Hybrid content DHT discovery with loopback KRPC nodes and independent TCP peers."""
from pathlib import Path
import select
import socket
import struct
import tempfile

from BtDhtBackendTest import Node, settings, wait_for_queries
from BtHybridMetadataTest import child_of, magnet
from BtHybridTest import (BLOCK, DATA, PIECE, SMALL, add, engine, free_port, hybrid, read, remove,
                          serving, status, tracker, verify, wait)
from BtHybridTrackerTest import bridge, routes
from BtV2BackendTest import NATIVE, send, source
from BtV2SeedTest import block, check_block, identities, peer, unchoke
from BtV2SwarmTest import outgoing


def check(node, keys, port, lookups=1):
    assert not node.errors, node.errors
    assert sorted(k for k, _ in node.queries) == sorted(keys * lookups), node.queries
    assert len({p for _, p in node.queries}) == 1, node.queries
    expected = [(key, port) for key in keys] if port else []
    assert sorted(node.announces) == sorted(expected), node.announces


def complete(call, gid, folder, meta):
    s = wait(lambda: status(call, gid, "complete"), 6)
    assert s["btBackend"] == "native" and s["infoHash"] == identities(meta)[0].hex(), s
    verify(folder / "a", SMALL)


def dual(root):
    meta = hybrid()
    keys = identities(meta)
    folder, port = root / "dual", free_port()
    with Node() as v4, Node("::1") as v6, bridge("::1") as (sock, address), \
            engine(folder, *settings(v4, v6), listen=port) as (call, _):
        v6.peers[keys[1]] = address
        gid = add(call, meta, **{"seed-time": "1"})
        with source(sock, meta, b"\xe0") as writer:
            wait(lambda: all(len(n.announces) == 2 for n in (v4, v6)), 5)
            send(writer, {0: DATA[:PIECE], 1: DATA[PIECE:2 * PIECE], 2: DATA[-7:]})
        serving(call, gid, len(DATA))
        verify(folder / "a", DATA)
        with peer(port, meta, mode="v1") as old, peer(port, meta, host="::1") as direct:
            for conn in old, direct:
                unchoke(conn)
                check_block(conn, block(2, 0, 7), DATA[-7:])
        remove(call, gid)
        for node in v4, v6:
            assert len(node.pings) == 1
            check(node, keys, port)
        assert v4.queries[0][1] == v6.queries[0][1]
    print("PASS dual-stack v2-only source, both registrations survive seed handoff", flush=True)


def stalled(root, active):
    folder = root / f"stalled-{active}"
    meta, port = hybrid(SMALL), free_port()
    keys = identities(meta)
    with Node() as node, bridge() as (sock, address), \
            engine(folder, *settings(node), "--dht-message-timeout=25", listen=port) as (call, _):
        node.held.add(keys[1 - active])
        node.peers[keys[active]] = address
        gid = add(call, meta)
        connection = source if active else outgoing
        with connection(sock, meta, b"\x80") as writer:
            wait(lambda: node.pending, 5)
            send(writer, {0: SMALL})
        complete(call, gid, folder, meta)
        node.release(keys[1 - active])
        assert node.announces == [(keys[active], port)], node.announces
    print("PASS independent progress and cancellation, active route", active, flush=True)


def early_handoff(root):
    # A lookup cancelled at handoff must restart. The other identity has already
    # announced and must keep its 15-minute deadline.
    meta, port = hybrid(SMALL), free_port()
    first, second = identities(meta)
    with Node() as node, bridge() as (sock, address), \
            engine(root / "handoff", *settings(node), listen=port) as (call, _):
        node.held.add(first)
        node.peers[second] = address
        gid = add(call, meta, **{"seed-time": "1"})
        with source(sock, meta, b"\x80") as writer:
            wait(lambda: first in node.pending, 5)
            send(writer, {0: SMALL})
        serving(call, gid, len(SMALL))
        wait(lambda: len(node.queries) >= 3, 5)
        assert node.announces == [(second, port)], node.announces
        node.release(first)
        wait(lambda: len(node.announces) >= 2, 5)
        remove(call, gid)
        assert node.announces == [(second, port), (first, port)], node.announces
        assert sorted(k for k, _ in node.queries) == sorted([first, first, second])
    print("PASS seed retries only the unfinished identity", flush=True)


def duplicate(root, first):
    folder = root / f"duplicate-{first}"
    meta, port = hybrid(SMALL), free_port()
    keys = identities(meta)
    with Node() as node, bridge() as (sock, address), \
            engine(folder, *settings(node), listen=port) as (call, _):
        node.held.add(keys[1 - first])
        node.peers.update(dict.fromkeys(keys, address))
        gid = add(call, meta)
        with sock.accept()[0] as rejected:
            rejected.settimeout(6)
            request = read(rejected, 68)
            assert request[28:48] == keys[first] and bool(request[27] & 16) == (first == 0)
            wait(lambda: node.pending, 5)
            node.release(keys[1 - first])
            wait(lambda: len(node.announces) == 2, 5)
            assert not select.select([sock], [], [], .2)[0]
        other = outgoing if first else source
        with other(sock, meta, b"\x80") as writer:
            send(writer, {0: SMALL})
        complete(call, gid, folder, meta)
        check(node, keys, port)
        assert not select.select([sock], [], [], .1)[0]
    print("PASS one endpoint, alternate handshake after rejection", first, flush=True)


def seed_only(root):
    folder, port = root / "seed", free_port()
    folder.mkdir()
    (folder / "a").write_bytes(DATA)
    meta = hybrid()
    keys = identities(meta)
    with Node() as node, bridge() as (sock, address), \
            engine(folder, *settings(ipv4=True), "--check-integrity=true", listen=port) as (call, _):
        meta[b"nodes"] = [[node.host.encode(), node.port]]
        node.peers.update(dict.fromkeys(keys, address))
        gid = add(call, meta, **{"seed-time": "1"})
        serving(call, gid, len(DATA))
        wait(lambda: len(node.announces) >= 2, 5)
        assert not select.select([sock], [], [], .2)[0]
        with peer(port, meta) as reader:
            unchoke(reader)
            check_block(reader, block(0), DATA[:BLOCK])
        remove(call, gid)
        check(node, keys, port)
        assert len(node.pings) == 1, node.pings
    print("PASS local seed with one embedded bootstrap and no outbound TCP", flush=True)


def exhausted(root):
    folder = root / "exhausted"
    meta, port = hybrid(SMALL), free_port()
    keys = identities(meta)
    with routes(meta) as job, Node() as node, bridge() as (sock, address), \
            engine(folder, *settings(node), listen=port) as (call, _):
        job.intervals = [0, 0]
        node.held.add(keys[1])
        node.peers[keys[1]] = address
        gid = add(call, meta)
        wait(lambda: node.pending and node.announces and all(len(r) >= 3 for r in job.records), 6)
        assert status(call, gid), job.records
        node.release(keys[1])
        with source(sock, meta, b"\x80") as writer:
            send(writer, {0: SMALL})
        complete(call, gid, folder, meta)
        check(node, keys, port)
    print("PASS empty v1 lookup and exhausted trackers wait for the first v2 reply", flush=True)


def cancel(root):
    folder = root / "cancel"
    paused, removed = hybrid(SMALL), hybrid()
    keys, gone = identities(paused), identities(removed)
    with Node() as node, bridge() as (sock, address):
        node.held.update(keys + gone)
        node.peers.update(dict.fromkeys(keys + gone, address))
        with engine(folder, *settings(node)) as (call, _):
            gid = add(call, paused)
            other = add(call, removed, **{"index-out": "1=other.bin"})
            wait(lambda: len(node.pending) == 4, 6)
            call("pause", gid)
            remove(call, other)
            wait(lambda: status(call, gid, "paused"), 5)
            for key in keys + gone:
                node.release(key)
            call("saveSession")
            assert not select.select([sock], [], [], .2)[0]
        check(node, keys + gone, 0)
        node.queries.clear()
        del node.peers[keys[0]]
        port = free_port()
        with engine(folder, *settings(ipv4=True), restore=(gid,), listen=port) as (call, _):
            assert status(call, gid, "paused")["btBackend"] == "native"
            call("unpause", gid)
            with source(sock, paused, b"\x80") as writer:
                wait(lambda: len(node.announces) == 2, 5)
                send(writer, {0: SMALL})
            complete(call, gid, folder, paused)
            check(node, keys, port)
    print("PASS pause, remove, late replies and cache-only restart", flush=True)


def no_listener(root):
    folder = root / "query-only"
    meta = hybrid(SMALL)
    keys = identities(meta)
    with Node() as node, bridge() as (sock, address), socket.socket() as busy:
        busy.bind(("0.0.0.0", 0))
        busy.listen()
        node.peers[keys[1]] = address
        with engine(folder, *settings(node), listen=busy.getsockname()[1]) as (call, _):
            gid = add(call, meta)
            with source(sock, meta, b"\x80") as writer:
                wait(lambda: len(node.queries) == 2, 5)
                send(writer, {0: SMALL})
            complete(call, gid, folder, meta)
        check(node, keys, 0)
    print("PASS no listener, both hashes lookup-only", flush=True)


def private(root):
    folder = root / "private"
    meta, port = hybrid(SMALL), free_port()
    meta[b"info"][b"private"] = 1
    with routes(meta) as job, Node() as node, bridge() as (sock, address), \
            engine(folder, *settings(node), listen=port) as (call, _):
        job.endpoints[1] = address
        gid = add(call, meta, **{"seed-time": "1"})
        with source(sock, meta, b"\x80") as writer:
            send(writer, {0: SMALL})
        serving(call, gid, len(SMALL))
        remove(call, gid)
        assert not node.pings and not node.queries and not node.announces
    print("PASS private content stays off DHT during download and seeding", flush=True)


def magnet_child(root):
    src, dest = root / "origin", root / "magnet"
    src.mkdir()
    (src / "a").write_bytes(DATA)
    meta, port, target = hybrid(), free_port(), free_port()
    keys = identities(meta)
    with tracker() as (server, url), engine(src, NATIVE, "--check-integrity=true",
                                            listen=port) as (seed, _):
        server.seed_port = port
        gid = add(seed, {**meta, b"announce": url.encode()})
        serving(seed, gid, len(DATA))
        with Node() as node, engine(dest, *settings(node), listen=target) as (call, _):
            node.peers[keys[1]] = socket.inet_aton(node.host) + struct.pack("!H", port)
            parent = call("addUri", [magnet(meta)], {"pause-metadata": "true", "seed-time": "1"})
            child = child_of(call, parent, keys[0].hex(), "native")
            assert status(call, parent, "complete")["btBackend"] == "native"
            check(node, keys, 0)
            call("unpause", child)
            serving(call, child, len(DATA))
            verify(dest / "a", DATA)
            wait(lambda: len(node.announces) == 2, 5)
            remove(call, child)
            check(node, keys, target, 2)
        remove(seed, gid)
    print("PASS DHT-only magnet parent and v2-only child source", flush=True)


def rediscover(root):
    folder = root / "rediscover"
    meta, port = hybrid(SMALL), free_port()
    keys = identities(meta)
    with Node() as node, bridge() as (sock, address), \
            engine(folder, *settings(node), listen=port) as (call, _):
        gid = add(call, meta)
        wait(lambda: len(node.announces) == 2, 6)
        node.peers[keys[1]] = address
        wait_for_queries([(call, gid)], lambda: len(node.queries) >= 4)
        with source(sock, meta, b"\x80") as writer:
            send(writer, {0: SMALL})
        complete(call, gid, folder, meta)
        check(node, keys, port, 2)
        for key in keys:
            first, second = node.query_times[key]
            assert second - first >= 59, node.query_times
    print("PASS both hashes rediscovered without a second port announcement", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        dual(root)
        for index in range(2):
            stalled(root, index)
            duplicate(root, index)
        for case in (early_handoff, seed_only, exhausted, cancel, no_listener, private,
                     magnet_child, rediscover):
            case(root)
