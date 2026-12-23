"""Loopback BEP 19 mirrors and mixed discovery in the native v1 backend."""
from pathlib import Path
import shutil
import tempfile

from BitTorrentTransferTest import free_port, wait
from BtBackendTest import NATIVE, checkpoint, engine, source, status, verify
from BtContinueTest import block, peer, serving
from BtDhtBackendTest import Node, jobs, settings
from BtHttpsTrackerTest import certificate
from BtUdpTrackerTest import tracker
from BtWebSeedBackendTest import BATCH, DATA, NAME, PIECE, add, completed, info, interval, ranges
from BtWebSeedMultiTest import FILES, NAMES, PARTS, ROOT, SPARSE, bundle, requests
from BtWebSeedTest import origin


def mirrors(root):
    first = interval(0, BATCH)
    tail = [interval(BATCH, 2 * BATCH), interval(2 * BATCH, len(DATA))]
    for case in ("size", "short", "corrupt"):
        folder = root / case
        failed = 0 if case == "corrupt" else 1
        with origin(lambda i: case if i == failed else "good", payload=DATA) as a, \
                origin(host="::1", payload=DATA) as b, origin(payload=DATA) as unused, \
                engine(folder, *NATIVE) as (call, _):
            url = a.url + "/first"
            gid = add(call, {b"info": info(), b"url-list": [url.encode()] * 2},
                      [url, b.url + "/second", unused.url + "/last"])
            completed(call, gid)
            verify(folder / NAME, DATA)
            if case == "corrupt":
                assert ranges(a) == [first]
                assert ranges(b) == [interval(PIECE, 2 * PIECE), *tail], ranges(b)
            else:
                assert ranges(a) == [first, tail[0]], ranges(a)
                assert ranges(b) == tail, ranges(b)
            assert b.connections == 1 and not unused.connections
    print("PASS ordered mirrors, duplicate removal, bad range, truncation and hash", flush=True)


def multi(root):
    folder = root / "multi"
    # Failure on the second member must not discard the prefix of this piece.
    with origin(lambda i: "failure" if i == 1 else "good", payload=FILES) as a, \
            origin(payload=FILES) as b, engine(folder, *NATIVE) as (call, _):
        urls = [(a.url + "/files").encode(), (b.url + "/files/").encode()]
        gid = add(call, {b"info": bundle(), b"url-list": urls},
                  **{"select-file": "1,3", "index-out": "3=tail.bin"})
        state = wait(lambda: status(call, gid, "complete"), 8)
        assert state["btBackend"] == "native" and int(state["completedLength"]) == 21041
        assert requests(a) == SPARSE[:2] and requests(b) == SPARSE[1:], (requests(a), requests(b))
        verify(folder / ROOT / NAMES[0], PARTS[0])
        verify(folder / "tail.bin", PARTS[2])
        assert not (folder / ROOT / NAMES[1]).exists()
    print("PASS member-relative retry across mirrors with skipped file and local rename", flush=True)


def exhaustion(root):
    folder = root / "failed"
    with origin("ignored", payload=DATA) as a, origin("redirect", payload=DATA) as b, \
            engine(folder, *NATIVE) as (call, proc):
        gid = add(call, {b"info": info()}, [a.url, b.url, a.url])
        state = wait(lambda: (v := call("tellStatus", gid))["status"] == "error" and v, 8)
        assert state["btBackend"] == "native" and state["completedLength"] == "0"
        assert not (folder / NAME).exists()
        assert ranges(a) == ranges(b) == [interval(0, BATCH)]
        call("shutdown")
        assert proc.wait(8) == int(state["errorCode"])
    print("PASS bounded exhaustion and no unverified output", flush=True)


def content(job):
    return {b"info": info(job.data, job.size, "source.bin"), b"announce": job.url.encode()}


def peers(root):
    for mode in ("plain", "cut", "empty", "corrupt"):
        folder = root / ("peers-" + mode)
        with source(folder, mode) as job, origin(payload=job.data) as s, \
                engine(folder, *NATIVE) as (call, _):
            if mode == "cut":
                job.seeds[0].role = "cut"
            gid = add(call, content(job), [s.url + "/source"])
            state = wait(lambda: status(call, gid, "complete"), 8)
            assert state["btBackend"] == "native", state
            verify(folder / "source.bin", job.data)
            total = len(job.data)
            if mode == "plain":
                assert not s.connections
            elif mode == "corrupt":
                assert ranges(s)[0] == interval(0, job.size), ranges(s)
            else:
                start = PIECE if mode == "cut" else 0
                assert ranges(s) == [interval(start, job.size)] + [
                    interval(i, min(i + job.size, total)) for i in range(job.size, total, job.size)
                ], ranges(s)
            if mode != "corrupt":
                job.check_transfer(total)
    print("PASS healthy peer priority, reclaimed gaps, empty tracker, bad peer and totals", flush=True)


def udp_backup(root):
    folder = root / "backup"
    with source(folder, "dual") as job, tracker(job, "expiry", "::1") as udp, \
            origin(payload=job.data) as s, engine(folder, *NATIVE) as (call, _):
        primary, backup = job.seeds
        primary.role, backup.role = "cut", "plain"
        original = job.announce

        def announce(values, server):
            original(values, server)
            return {b"interval": 600, b"peers": primary.address}

        job.announce = announce
        meta = content(job)
        meta[b"announce-list"] = [[job.url.encode()], [udp.url.encode()]]
        gid = add(call, meta, [s.url + "/unused"])
        final = wait(lambda: status(call, gid, "complete"), 8)
        assert final["btBackend"] == "native"
        assert udp.events[0] == ("started", PIECE, len(job.data)), udp.events
        assert backup.requests and primary.requests[0] not in backup.requests
        assert not s.connections
        verify(folder / "source.bin", job.data)
    print("PASS due backup tracker before HTTP", flush=True)


def recover_peers(root):
    # A second discovery round should still work after the HTTP list is exhausted.
    folder = root / "recover"
    with source(folder) as job, origin("failure", payload=job.data) as s, \
            engine(folder, *NATIVE) as (call, _):
        original = job.announce

        def announce(values, server):
            reply = original(values, server)
            return {b"interval": 0, b"peers": b""} if len(job.events) == 1 else reply

        job.announce = announce
        gid = add(call, content(job), [s.url])
        state = wait(lambda: status(call, gid, "complete"), 8)
        assert state["btBackend"] == "native" and job.seeds[0].requests
        assert ranges(s) == [interval(0, job.size)]
        job.check_transfer(len(job.data))
        verify(folder / "source.bin", job.data)
    print("PASS rediscovery after mirror exhaustion", flush=True)


def refreshed(root):
    folder = root / "refresh"
    with source(folder) as job, engine(folder, *NATIVE) as (call, _):
        original = job.announce

        def announce(values, server):
            reply = original(values, server)
            return {b"interval": 1, b"peers": b""} if len(job.events) == 1 else reply

        def hold_first(i):
            if not i:
                wait(lambda: len(job.events) >= 2, 6)
            return "good"

        job.announce = announce
        with origin(hold_first, payload=job.data) as s:
            gid = add(call, content(job), [s.url])
            final = wait(lambda: status(call, gid, "complete"), 10)
            assert final["btBackend"] == "native" and job.events[1][0] == "update"
            assert job.seeds[0].requests
            first = min(i for i, _ in job.seeds[0].requests)
            assert first >= 1
            assert ranges(s) == [interval(i * job.size, (i + 1) * job.size) for i in range(first)]
            job.check_transfer(len(job.data))
            verify(folder / "source.bin", job.data)
    print("PASS periodic tracker refresh during HTTP and return to peers", flush=True)


def dht(root):
    folder = root / "dht"
    with jobs(folder) as create, Node("::1") as node:
        job = create("::1")
        node.peers[job.digest] = job.seeds[0].address
        node.held.add(job.digest)

        def hold_first(i):
            if not i:
                wait(lambda: job.digest in node.pending, 6)
                node.release(job.digest)
                wait(lambda: node.announces, 6)
            return "good"

        with origin(hold_first, payload=job.data) as s, engine(folder, *settings(node)) as (call, _):
            gid = add(call, {b"info": job.info}, [s.url])
            assert call("tellStatus", gid, ["btBackend"]) == {"btBackend": "native"}
            job.finish(call, gid, folder)
            assert job.seeds[0].requests and not job.events
            first = min(i for i, _ in job.seeds[0].requests)
            assert first >= 1
            assert ranges(s) == [interval(i * job.size, (i + 1) * job.size) for i in range(first)]
    print("PASS trackerless HTTP with a late IPv6 DHT source", flush=True)


def resume(root):
    folder = root / "resume"
    with origin(lambda i: "headers" if i == 1 else "failure" if i == 2 else "good",
                payload=DATA) as a, origin(payload=DATA) as b:
        with engine(folder, *NATIVE) as (call, _):
            gid = add(call, {b"info": info()}, [a.url, b.url])
            assert a.stalled.wait(6)
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            assert checkpoint(folder)[:2] == (gid, BATCH)
            assert not b.connections
            call("saveSession")
        a.release.set()
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            assert status(call, gid, "paused")["btBackend"] == "native"
            call("unpause", gid)
            completed(call, gid)
            assert ranges(a) == [interval(0, BATCH), interval(BATCH, 2 * BATCH),
                                 interval(BATCH, 2 * BATCH)]
            assert ranges(b) == [interval(BATCH, 2 * BATCH), interval(2 * BATCH, len(DATA))]
            verify(folder / NAME, DATA)
    print("PASS pause without failover, RPC order and checkpoint restart", flush=True)


def cancel(root):
    for case in ("remove", "timeout"):
        folder = root / case
        with source(folder, "empty") as job, origin("body", payload=job.data) as a, \
                origin(payload=job.data) as b, engine(folder, *NATIVE, "--bt-stop-timeout=2") as (call, proc):
            gid = add(call, content(job), [a.url, b.url])
            assert a.stalled.wait(6)
            if case == "remove":
                call("remove", gid)
                wait(lambda: status(call, gid, "removed"), 4)
            else:
                wait(lambda: call("tellStatus", gid)["status"] == "error", 6)
                assert call("tellStatus", gid)["errorCode"] == "2"
                call("shutdown")
                assert proc.wait(8) == 2
            assert job.events[-1] == ("stopped", 0, len(job.data))
            assert not b.connections and not (folder / "source.bin").exists()
    print("PASS removal and task timeout do not start another mirror", flush=True)


def handoff(root):
    folder = root / "handoff"
    port = free_port()
    with source(folder, "empty") as job, engine(folder, "--bt-backend=native", listen=port) as (call, _):
        with origin(payload=job.data) as s:
            gid = add(call, content(job), [s.url])
            serving(call, gid, len(job.data))
            assert ranges(s)[-1] == interval(4 * job.size, len(job.data))
        with peer(port, job.digest.hex()) as sock:
            block(sock, job.data, 0)
        wait(lambda: ("update", len(job.data), 0) in job.events, 6)
        call("remove", gid)
        wait(lambda: status(call, gid, "removed"), 5)
        assert [x for x in job.events if x[0] != "update"] == [
            ("started", 0, len(job.data)), ("completed", len(job.data), 0),
            ("stopped", len(job.data), 0)], job.events
    print("PASS seeding with original registration after HTTP shutdown", flush=True)


def encrypted(root):
    pair = certificate(root, "trusted", "DNS:localhost")
    with origin(pair=pair, payload=DATA) as wrong, origin("failure", payload=DATA) as plain, \
            origin(host="localhost", pair=pair, payload=DATA) as good, \
            engine(root / "tls", *NATIVE, f"--ca-certificate={pair[0]}",
                   "--tls-split-client-hello=64", "--tls-split-mode=record") as (call, _):
        urls = [wrong.url, plain.url, good.url]
        gid = add(call, {b"info": info(), b"url-list": [u.encode() for u in urls]})
        completed(call, gid)
        assert wrong.connections == 1 and not wrong.gets
        assert ranges(plain) == [interval(0, BATCH)]
        assert good.names == ["localhost"] and good.records == [64] and len(good.gets) == 3
        assert all("Cookie" not in h for _, _, h in good.gets)
    print("PASS certificate refusal, explicit HTTP/HTTPS failover and split TLS", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("These interop fixtures require Python assertions")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        mirrors(root)
        multi(root)
        exhaustion(root)
        peers(root)
        udp_backup(root)
        recover_peers(root)
        refreshed(root)
        dht(root)
        resume(root)
        cancel(root)
        handoff(root)
        if not shutil.which("openssl"):
            raise SystemExit(77)
        encrypted(root)
