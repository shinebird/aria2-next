"""Native v1 magnets. Test both discovery paths on loopback with isolated route caches."""
from pathlib import Path
import socket
import struct
import tempfile

from BitTorrentTransferTest import encode, free_port, wait
from BtBackendTest import engine, row, status
from BtContinueTest import add, serving
from BtDhtBackendTest import Node, settings, wait_for_queries
from BtMetadataSessionTest import (EVENTS, ONLY, PAYLOAD, MetadataPeer, child_of, datagrams,
                                   finished, fixture, magnet)


def lookup_only(root, host):
    folder = root / ("v6" if host == "::1" else "v4")
    with Node(host) as node, fixture(folder, "normal", host=host) as job:
        node.peers[job.digest] = job.seeds[0].address
        uri = magnet(job.digest.hex())
        with engine(folder, *settings(node), "--enable-peer-exchange=true") as (call, _):
            gid = call("addUri", [uri], ONLY)
            state = finished(call, gid, job)
            assert state["bittorrent"]["announceList"] == []
            cached = call("addUri", [uri], {"pause": "true", "bt-load-saved-metadata": "true"})
            local = wait(lambda: status(call, cached, "paused"))
            assert local["btBackend"] == "native" and len(local["files"]) == 1
            assert not local.get("following") and local["bittorrent"]["announceList"] == []
            call("remove", cached)
        assert len(node.queries) == job.seeds[0].connections == 1
        assert not job.events and not node.announces
    print("PASS lookup only and minimal torrent cache", host, flush=True)


def stalled_tracker(root):
    folder = root / "stalled-tracker"
    with fixture(folder, "normal") as job, Node() as v4, Node("::1") as v6, \
            datagrams(job, "silent") as silent:
        v4.held.add(job.digest)
        v4.peers[job.digest] = job.seeds[0].address
        with engine(folder, *settings(v4, v6)) as (call, _):
            gid = call("addUri", [magnet(job.digest.hex(), silent.url)], ONLY)
            wait(lambda: silent.connects and v4.pending and v6.queries, 6)
            v4.release(job.digest)
            wait(lambda: status(call, gid, "complete"), 5)
            finished(call, gid, job)
            assert not silent.events and not v4.announces and not v6.announces
    print("PASS dual stack lookup while UDP tracker stalls", flush=True)


def fallback(root):
    # The same bad endpoint arrives twice. The tracker also supplies a good peer.
    folder = root / "fallback"
    with fixture(folder, "normal") as job, Node() as node:
        # After skipping the DHT duplicate, the fourth new tracker peer is valid.
        bad = [MetadataPeer(job, "127.0.0.1", "corrupt") for _ in range(4)]
        job.seeds[:0] = bad
        node.peers[job.digest] = bad[0].address
        original = job.announce

        def announce(values, server):
            wait(lambda: bad[0].connections, 5)
            return original(values, server)

        job.announce = announce
        with engine(folder, *settings(node), "--bt-stop-timeout=5") as (call, _):
            gid = call("addUri", [magnet(job.digest.hex(), job.url)], ONLY)
            finished(call, gid, job)
            assert [s.connections for s in job.seeds] == [1] * 5
            assert job.events == EVENTS and not node.announces
    print("PASS corrupted DHT peer, cross-source deduplication and tracker recovery", flush=True)


def restart(root):
    folder = root / "restart"
    with fixture(folder, "hold") as job, Node() as node:
        uri = magnet(job.digest.hex())
        node.peers[job.digest] = job.seeds[0].address
        with engine(folder, *settings(node)) as (call, _):
            gid = call("addUri", [uri], ONLY)
            assert job.started.wait(6)
            call("pause", gid)
            paused = wait(lambda: status(call, gid, "paused"), 4)
            assert paused["completedLength"] == "0" and not job.cache.exists()
            assert row(folder, "SELECT count(*) FROM task_proto_ext WHERE task_id IN "
                       "(SELECT task_id FROM tasks WHERE gid=?)", gid) == (0,)
        job.seeds[0].role = "normal"
        with engine(folder, *settings(ipv4=True), restore=(gid,)) as (call, _):
            assert status(call, gid, "paused")["btBackend"] == "native"
            call("unpause", gid)
            finished(call, gid, job)
        assert job.seeds[0].connections == len(node.queries) == 2 and not node.announces
    print("PASS paused parent restores with cached routes and no partial info", flush=True)


def cancel(root):
    folder = root / "remove"
    with fixture(folder, "normal") as job, Node() as node, datagrams(job, "silent") as silent:
        node.held.add(job.digest)
        with engine(folder, *settings(node)) as (call, _):
            gid = call("addUri", [magnet(job.digest.hex(), silent.url)], ONLY)
            wait(lambda: node.pending and silent.connects, 5)
            call("remove", gid)
            state = wait(lambda: status(call, gid, "removed"), 4)
            node.release(job.digest)
            assert not state.get("followedBy") and not job.cache.exists()
        assert not silent.events and not node.announces and not job.seeds[0].connections
    print("PASS remove during concurrent discovery", flush=True)


def unavailable(root):
    with Node() as node, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("0.0.0.0", 0))
        for blocked in (True, False):
            folder = root / ("unavailable" if blocked else "timeout")
            extra = f"--dht-listen-port={udp.getsockname()[1]}" if blocked else "--bt-stop-timeout=2"
            with fixture(folder, "normal") as job, engine(folder, *settings(node), extra) as (call, proc):
                gid = call("addUri", [magnet(job.digest.hex())], ONLY)
                wait(lambda: call("tellStatus", gid, ["status"])["status"] == "error", 6)
                state = call("tellStatus", gid)
                assert state["btBackend"] == "native" and not job.cache.exists()
                code = 1 if blocked else 2
                assert state["errorCode"] == str(code), state
                if blocked:
                    assert "DHT unavailable" in state["errorMessage"], state
                assert call("shutdown") == "OK" and proc.wait(10) == code
        # The same bind failure must leave a working tracker usable.
        folder = root / "tracker-only"
        with fixture(folder, "normal") as job, engine(
                folder, *settings(node), f"--dht-listen-port={udp.getsockname()[1]}") as (call, _):
            gid = call("addUri", [magnet(job.digest.hex(), job.url)], ONLY)
            finished(call, gid, job)
            assert job.events == EVENTS
        assert len(node.queries) == 1 and not node.announces
    print("PASS bind failure with and without a tracker, no-progress timeout", flush=True)


def relay(root, private):
    folder = root / ("private" if private else "relay")
    with fixture(folder, "normal", private=private) as job, Node() as node, Node() as origin:
        src, dst = folder / "src", folder / "dst"
        src.mkdir()
        (src / "sample").write_bytes(PAYLOAD)
        raw = b"d4:info" + job.info + b"e"
        digest = job.digest.hex()
        first = free_port()
        endpoint = socket.inet_aton("127.0.0.1") + struct.pack("!H", first)
        uri = magnet(digest)
        sender_flags = [*settings(origin), "--check-integrity=true", "--peer-id-prefix=" + "S" * 20]
        if private:
            # Hold the parent's lookup while the tracker completes. The private
            # content child may register with this tracker but must never query DHT.
            node.held.add(job.digest)
            uri = magnet(digest, job.url)
            raw = b"d8:announce" + encode(job.url.encode()) + raw[1:]
            original = job.announce

            def announce(values, server):
                if int(values["port"][0]) == first:
                    return {b"interval": 60, b"peers": b""}
                if not job.events:
                    wait(lambda: node.pending, 5)
                original(values, server)
                return {b"interval": 60, b"peers": endpoint}

            job.announce = announce
        else:
            node.peers[job.digest] = endpoint
        with engine(src, *sender_flags, listen=first) as (sender, _):
            seed = add(sender, raw, **{"seed-time": "1"})
            serving(sender, seed, len(PAYLOAD))
            second = free_port()
            with engine(dst, *settings(node), "--enable-peer-exchange=true", "--pause-metadata=true",
                        "--seed-time=1", listen=second) as (call, _):
                parent = call("addUri", [uri])
                child = child_of(call, parent, digest, "native")
                assert status(call, parent, "complete")["btBackend"] == "native"
                assert len(node.queries) == 1 and not node.announces
                assert not (dst / "sample").exists()
                call("unpause", child)
                serving(call, child, len(PAYLOAD))
                assert (dst / "sample").read_bytes() == PAYLOAD
                if private:
                    assert job.events[:2] == EVENTS, job.events
                    assert len(node.queries) == 1 and not node.announces and not origin.queries
                    node.release(job.digest)
                else:
                    wait(lambda: node.announces, 5)
                    assert len(node.queries) == 2 and node.announces == [(job.digest, second)]
                    assert not job.events
                call("remove", child)
                wait(lambda: status(call, child, "removed"), 4)
            sender("remove", seed)
            wait(lambda: status(sender, seed, "removed"), 4)
        if private:
            assert len(node.queries) == 1 and not node.announces
            assert [event[0] for event in job.events] == [
                "started", "stopped", "started", "completed", "stopped"], job.events
    print("PASS native parent to seeding child", folder.name, flush=True)


def rediscovery(root):
    # The tracker runs out of rounds long before the next DHT lookup.
    folder = root / "rediscovery"
    with fixture(folder, "normal") as job, Node() as node:
        original = job.announce

        def empty(values, server):
            original(values, server)
            return {b"interval": 1, b"peers": b""}

        job.announce = empty
        with engine(folder, *settings(node)) as (call, _):
            gid = call("addUri", [magnet(job.digest.hex(), job.url)], ONLY)
            wait(lambda: node.queries and len(job.events) >= 3, 8)
            assert not job.seeds[0].connections
            node.peers[job.digest] = job.seeds[0].address
            wait_for_queries([(call, gid)], lambda: len(node.queries) >= 2)
            finished(call, gid, job)
            first, second = node.query_times[job.digest]
            assert second - first >= 59.9 and not node.announces
            assert [e[0] for e in job.events] == ["started", "update", "update", "stopped"]
    print("PASS DHT retry after three empty tracker rounds", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for host in ("127.0.0.1", "::1"):
            lookup_only(root, host)
        stalled_tracker(root)
        fallback(root)
        restart(root)
        cancel(root)
        unavailable(root)
        for private in (False, True):
            relay(root, private)
        rediscovery(root)
