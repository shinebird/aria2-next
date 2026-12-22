"""Mixed native tracker tiers, failover and final events on loopback."""
from contextlib import ExitStack, nullcontext
from pathlib import Path
import select
import shutil
import socket
import struct
import tempfile
import threading
import time

from BtBackendTest import (BLOCK, MeteredSeed, NATIVE, announce_list, engine, free_port,
                           resume, source, status, verify, wait)
from BtContinueTest import block, hello, peer
from BtHttpsTrackerTest import certificate, check_requests, secure
from BtSingleFileTest import frame, read, request, send_piece
from BtUdpTrackerTest import tracker


def check_list(call, gid, tiers):
    state = call("tellStatus", gid, ["btBackend", "bittorrent"])
    assert state["btBackend"] == "native", state
    bt = state["bittorrent"]
    assert bt["announceList"] == tiers, state
    skipped = [url for tier in tiers for url in tier if url.startswith(("ws://", "wss://"))]
    if skipped:
        assert bt["skippedTrackers"] == skipped, bt
    else:
        assert "skippedTrackers" not in bt, bt


def start(job, call, tiers):
    announce_list(job, tiers)
    gid = job.add(call, pause="true")
    check_list(call, gid, tiers)
    call("unpause", gid)
    return gid


def filtered(root):
    folder = root / "filtered"
    with source(folder, "empty") as job, tracker(job) as udp, engine(folder, *NATIVE) as (call, _):
        excluded = "ws://127.0.0.1:1/unused"
        extra = "http://[::1]:1/extra"
        announce_list(job, [[excluded], [job.url, udp.url]])
        gid = job.add(call, **{"pause": "true", "bt-exclude-tracker": excluded, "bt-tracker": extra})
        check_list(call, gid, [[job.url, udp.url], [extra]])
        call("remove", gid)
        assert not job.events and not udp.connects
        print("filtered and appended RPC tiers", flush=True)


def dictionaries(root, malformed):
    folder = root / ("invalid-list" if malformed else "dual-list")
    with source(folder, "plain" if malformed else "dual") as job, tracker(job) as udp:
        original = job.announce

        def announce(values, server):
            original(values, server)
            peers = [b"bad", {}, {b"port": 1}, {b"ip": b"127.0.0.1", b"port": 65536}]
            if not malformed:
                v4, v6 = job.seeds
                peers.extend([{b"ip": b"::1", b"port": v6.port},
                              {b"ip": b"127.0.0.1", b"port": v4.port,
                               b"peer id": bytes([v4.port % 64]) * 20},
                              {b"ip": b"::ffff:127.0.0.1", b"port": v4.port}])
            return {b"interval": 1, b"peers": peers}

        job.announce = announce
        with engine(folder, *NATIVE) as (call, _):
            gid = start(job, call, [[job.url], [udp.url]])
            wait(lambda: status(call, gid, "complete"), 10)
            verify(folder / "source.bin", job.data)
            assert all(seed.connections == 1 and seed.requests for seed in job.seeds)
            if malformed:
                assert job.events[0] == ("started", 0, len(job.data))
                assert job.events[1:] == udp.events and udp.events, job.events
                job.check_transfer(len(job.data), start=1)
            else:
                assert not udp.connects
                job.check_transfer(len(job.data))
            print("dictionary peers", folder.name, flush=True)


def empty_first(root, udp_first, pair=None):
    web = "https" if pair else "http"
    folder = root / (f"udp-{web}" if udp_first else f"{web}-udp")
    # The seed is IPv4 only, so an IPv6 UDP tracker returns no candidates.
    with source(folder) as job, tracker(job, "expiry", "::1" if udp_first else "127.0.0.1") as udp, \
            tracker(job) as unused, (secure(job, pair) if pair else nullcontext()) as tls:
        original, events = job.announce, []

        def announce(values, server):
            reply = original(values, server)
            events.append(job.events[-1])
            if not udp_first:
                reply[b"peers"] = []
            reply[b"min interval"] = 1800
            return reply

        job.announce = announce
        urls = [tls.url if tls else job.url, udp.url]
        if udp_first:
            urls.reverse()
        tiers = [[urls[0]], [urls[1]], [unused.url]]
        ca = [f"--ca-certificate={pair[0]}"] if pair else []
        with engine(folder, *NATIVE, *ca) as (call, _):
            gid = start(job, call, tiers)
            wait(lambda: status(call, gid, "complete"), 9)
            size = len(job.data)
            assert events == udp.events == [
                ("started", 0, size), ("completed", size, 0), ("stopped", size, 0)], job.events
            assert not unused.connects and job.seeds[0].connections == 1
            if tls:
                check_requests(tls, None)
            check_list(call, gid, tiers)
            verify(folder / "source.bin", job.data)
            print("empty first tracker", folder.name, flush=True)


def empty_intervals(root, exhaust):
    folder = root / ("exhaust" if exhaust else "intervals")
    with source(folder) as job, tracker(job, "error") as failed:
        original, history = job.announce, []
        a, b = (job.url.replace("fixture=643", "fixture=" + tag) for tag in ("a", "b"))

        def announce(values, server):
            reply = original(values, server)
            tag = values["fixture"][0]
            event = job.events[-1][0]
            history.append((tag, event, time.monotonic()))
            if not exhaust and tag == "b" and event == "update":
                return reply
            # A becomes due first, then goes quiet. B's original deadline still applies.
            delay = 2 if tag == "b" else (1 if event == "started" else 1800)
            return {b"interval": 0 if exhaust else delay, b"peers": b""}

        job.announce = announce
        with engine(folder, *NATIVE) as (call, proc):
            gid = start(job, call, [[a], [b], [failed.url]])
            wait(lambda: call("tellStatus", gid, ["status"])["status"] in ("error", "complete"), 10)
            final = call("tellStatus", gid)
            assert final["status"] == ("error" if exhaust else "complete"), final
            for tag, delay in (("a", 1), ("b", 2)):
                records = [(e, t) for k, e, t in history if k == tag]
                if exhaust:
                    assert [e for e, _ in records] == ["started", "update", "update", "stopped"], history
                    assert all(records[i][1] - records[i - 1][1] >= .24 for i in (1, 2)), history
                else:
                    assert records[0][0] == "started" and records[1][0] == "update", history
                    assert records[1][1] - records[0][1] >= delay - .05, history
                    assert [e for e, _ in records[-2:]] == ["completed", "stopped"], history
            assert failed.connects and not failed.announces
            if exhaust:
                assert len(failed.connects) == 3 and not job.seeds[0].connections
                assert final["errorCode"] == "1" and "Tracker discovery exhausted" in final["errorMessage"], final
                assert not (folder / "source.bin").exists()
                # An exhausted download also determines the process exit code.
                assert call("shutdown") == "OK"
                assert proc.wait(15) == 1
            else:
                verify(folder / "source.bin", job.data)
            print("successful empty replies followed by failure", folder.name, flush=True)


def empty_promotion(root):
    folder = root / "promotion"
    with source(folder, "empty") as job, tracker(job) as unused:
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        original, history = job.announce, []
        urls = [job.url.replace("fixture=643", "fixture=" + tag) for tag in ("a", "b")]

        def announce(values, server):
            reply = original(values, server)
            tag = values["fixture"][0]
            event, _, left = job.events[-1]
            history.append((tag, event, left))
            # Only the second URL in the shuffled tier supplies a peer on registration.
            if tag == history[0][0] or event != "started":
                return {b"interval": 1, b"peers": b""}
            return reply

        job.announce = announce
        with engine(folder, "--bt-backend=native", "--seed-time=2") as (call, _):
            gid = start(job, call, [urls, [unused.url]])
            wait(lambda: seed.requests and len(history) >= 3, 7)
            first, preferred = history[0][0], history[1][0]
            size = len(job.data)
            assert first != preferred and history[:3] == [
                (first, "started", size), (preferred, "started", size), (preferred, "update", size)], history
            seed.commands.put("finish")
            wait(lambda: resume.seeding(call, gid), 7)
            wait(lambda: (preferred, "update", 0) in history, 6)
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            assert all(tag == preferred for tag, event, _ in history if event == "update"), history
            for event in ("completed", "stopped"):
                assert [tag for tag, ev, _ in history if ev == event] == [preferred, first], history
            assert not unused.connects and seed.connections == 1
            verify(folder / "source.bin", job.data)
            print("empty periodic replies during download and seeding, preferred", preferred, flush=True)


def exhausted_batch(root, case):
    folder = root / case
    same = case == "same-list"
    udp_first = case == "udp-cut"
    with source(folder, "dual") as job, socket.socket() as refused, \
            tracker(job, "expiry", "127.0.0.1" if udp_first else "::1") as udp, tracker(job) as unused:
        first, backup = job.seeds
        first.role, backup.role = "cut", "plain"
        # Reserve a loopback port without listening so the connect must fail.
        refused.bind(("127.0.0.1", 0))
        dead = socket.inet_aton("127.0.0.1") + struct.pack("!H", refused.getsockname()[1])
        original, http = job.announce, []

        def announce(values, server):
            original(values, server)
            http.append(job.events[-1])
            reply = {b"interval": 0 if case == "zero-cut" else 120,
                     b"peers": dead if case == "refused" else first.address}
            if udp_first or same:
                reply[b"peers6"] = backup.address
            if udp_first:
                reply[b"peers"] = b""
            return reply

        job.announce = announce
        tiers = [[udp.url], [job.url]] if udp_first else [[job.url], [udp.url]]
        tiers.append([unused.url])
        seed = case == "udp-cut"
        with engine(folder, "--bt-backend=native", "--bt-max-peers=1",
                    "--seed-time=2" if seed else "--seed-time=0") as (call, _):
            gid = start(job, call, tiers)
            if seed:
                wait(lambda: resume.seeding(call, gid), 10)
                call("pause", gid)
            wait(lambda: status(call, gid, "paused" if seed else "complete"), 10)
            verify(folder / "source.bin", job.data)
            size = len(job.data)
            end = [("completed", size, 0), ("stopped", size, 0)]
            primary, secondary = (udp.events, http) if udp_first else (http, udp.events)
            assert primary == [("started", 0, size), *end], primary
            if same:
                assert not udp.connects
            else:
                prior = 0 if case == "refused" else BLOCK
                assert secondary == [("started", prior, size), *end], secondary
            if case != "refused":
                assert first.connections == 1 and len(first.requests) == 2
                assert first.requests[0] not in backup.requests and first.requests[1] in backup.requests
            assert backup.connections == 1 and not unused.connects
            check_list(call, gid, tiers)
            print("exhausted peers", case, flush=True)


class IdleSeed(MeteredSeed):
    def serve(self, conn):
        # Keep the idle source online past the deadline for observing a new peer.
        conn.settimeout(20)
        super().serve(conn)


def refill(root, case):
    folder = root / ("refill-" + case)
    limit = 4 if case == "default" else 2
    options = [] if limit == 4 else ["--bt-max-peers=2"]
    with source(folder, "empty") as job, tracker(job) as unused, socket.socket() as refused:
        def seed(role):
            peer = IdleSeed(job, "127.0.0.1", role)
            job.seeds.append(peer)
            return peer

        # Keep the first piece's sources connected while the remaining slot turns over.
        staying = [seed("first") for _ in range(limit - 1)]
        for peer in staying:
            peer.commands.put("finish")
        departing, replacement, last = seed("odd"), seed("plain"), seed("plain")
        peers = b"".join(s.address for s in staying) + departing.address
        if case == "refused":
            refused.bind(("127.0.0.1", 0))
            peers += socket.inet_aton("127.0.0.1") + struct.pack("!H", refused.getsockname()[1])
        peers += replacement.address + last.address
        original = job.announce

        def announce(values, server):
            original(values, server)
            return {b"interval": 120, b"peers": peers}

        job.announce = announce
        with engine(folder, *NATIVE, *options) as (call, _):
            gid = start(job, call, [[job.url], [unused.url]])

            def ready(peer):
                if not peer.requests:
                    return False
                ports = sorted(int(p["port"]) for p in call("getPeers", gid))
                assert len(ports) <= limit, ports
                return (ports == sorted(s.port for s in [*staying, peer]) and
                        int(call("tellStatus", gid, ["completedLength"])["completedLength"]) == job.size)

            wait(lambda: ready(departing), 6)
            assert not replacement.connections and not last.connections
            departing.commands.put("disconnect")
            wait(lambda: ready(replacement), 6)
            assert not last.connections
            if case in ("pause", "remove"):
                call(case, gid)
                wait(lambda: status(call, gid, "paused" if case == "pause" else "removed"), 4)
                assert not last.connections and not call("getPeers", gid)
                assert [ev for ev, _, _ in job.events] == ["started", "stopped"], job.events
            else:
                replacement.commands.put("disconnect")
                wait(lambda: ready(last), 6)
                last.commands.put("finish")
                wait(lambda: status(call, gid, "complete"), 6)
                verify(folder / "source.bin", job.data)
                assert last.connections == 1
                assert all(i != 0 for s in (replacement, last) for i, _ in s.requests)
                assert len(last.requests) == (len(job.data) - job.size + BLOCK - 1) // BLOCK
                assert [ev for ev, _, _ in job.events] == ["started", "completed", "stopped"], job.events
            assert not unused.connects and all(s.connections == 1 for s in job.seeds if s is not last)
            print("refilled peer slot", case, flush=True)


def repeated_endpoint(root):
    # Keep a second connection alive while a refresh repeats the failed first address.
    folder = root / "repeated-endpoint"
    with source(folder, "empty") as job, tracker(job, "expiry", "::1") as udp:
        first, second, backup = [MeteredSeed(job, host, "plain") for host in ("127.0.0.1", "127.0.0.1", "::1")]
        job.seeds.extend((first, second, backup))
        first.commands.put("disconnect")
        backup.commands.put("finish")
        original, updates = job.announce, []

        def announce(values, server):
            original(values, server)
            event = job.events[-1][0]
            if event == "update":
                updates.append(time.monotonic())
            peers = first.address + second.address if event == "started" else first.address
            return {b"interval": 1, b"peers": peers}

        job.announce = announce
        with engine(folder, *NATIVE, "--bt-max-peers=1") as (call, _):
            gid = start(job, call, [[job.url], [udp.url]])
            wait(lambda: second.requests and len(updates) >= 2, 8)
            assert not udp.connects
            second.commands.put("disconnect")
            wait(lambda: status(call, gid, "complete"), 8)
            verify(folder / "source.bin", job.data)
            assert all(s.connections == 1 for s in job.seeds)
            assert udp.events[0] == ("started", 0, len(job.data))
            print("periodic replies did not requeue failed endpoint", flush=True)


def full_batch(root):
    # Fill both address families without starting a thread per failed connection.
    folder = root / "full-batch"
    with source(folder) as job, ExitStack() as sockets:
        listeners, addresses, updates = [], [], []
        for i in range(65):
            family, host = (socket.AF_INET6, "::1") if i % 2 else (socket.AF_INET, "127.0.0.1")
            listener = sockets.enter_context(socket.socket(family))
            listener.bind((host, 0))
            listener.listen()
            listener.settimeout(6)
            listeners.append(listener)
            addresses.append(socket.inet_pton(family, host) + struct.pack("!H", listener.getsockname()[1]))
        original = job.announce
        backup = job.url.replace("fixture=643", "fixture=backup")

        def announce(values, server):
            reply = original(values, server)
            if values["fixture"] == ["backup"]:
                return reply
            if "event" not in values:
                updates.append(time.monotonic())
                return {b"interval": 1, b"peers": addresses[64] + addresses[0]}
            return {b"interval": 1, b"peers": b"".join(addresses[:64:2]),
                    b"peers6": b"".join(addresses[1:64:2])}

        job.announce = announce
        with engine(folder, *NATIVE, "--bt-max-peers=1") as (call, _):
            gid = start(job, call, [[job.url], [backup]])
            for i, listener in enumerate(listeners):
                with listener.accept()[0] as conn:
                    conn.settimeout(5)
                    read(conn, 68)
                    if i == 63:
                        wait(lambda: len(updates) >= 2, 8)

            def completed():
                assert not select.select([listeners[0]], [], [], 0)[0], "requeued first address"
                return status(call, gid, "complete")

            wait(completed, 8)
            verify(folder / "source.bin", job.data)
            assert job.seeds[0].connections == 1
            print("full batch accepted a fresh peer without retrying a failed address", flush=True)


def discovery_limit(root):
    folder = root / "discovery-limit"
    with source(folder, "empty") as job:
        for _ in range(2):
            seed = MeteredSeed(job, "127.0.0.1", "plain")
            job.seeds.append(seed)
            for _ in range(3):
                seed.commands.put("disconnect")
        original, history = job.announce, []
        urls = [job.url.replace("fixture=643", f"fixture={i}") for i in range(2)]

        def announce(values, server):
            original(values, server)
            i = int(values["fixture"][0])
            history.append((i, job.events[-1][0], time.monotonic()))
            return {b"interval": 0, b"peers": job.seeds[i].address}

        job.announce = announce
        with engine(folder, *NATIVE) as (call, proc):
            gid = start(job, call, [[url] for url in urls])
            wait(lambda: call("tellStatus", gid, ["status"])["status"] == "error", 8)
            final = call("tellStatus", gid)
            assert final["errorCode"] == "1" and "Tracker discovery exhausted" in final["errorMessage"], final
            assert [(i, event) for i, event, _ in history] == [
                (i, event) for event in ("started", "update", "update", "stopped") for i in range(2)], history
            assert all(history[i][2] - history[i - 1][2] >= .24 for i in (2, 4)), history
            assert all(s.connections == 3 for s in job.seeds)
            assert call("shutdown") == "OK" and proc.wait(15) == 1
            print("two failed batches in each of three discovery rounds", flush=True)


def live_shortage(root, role):
    folder = root / ("shortage-" + role)
    with source(folder, "empty") as job, tracker(job, "expiry", "::1") as udp, tracker(job) as unused:
        first = IdleSeed(job, "127.0.0.1", role)
        backup = MeteredSeed(job, "::1", "plain")
        job.seeds.extend((first, backup))
        first.commands.put("finish")
        original, history = job.announce, []

        def announce(values, server):
            original(values, server)
            tag = values["fixture"][0]
            history.append((tag, job.events[-1][0], time.monotonic()))
            interval = 1 if role == "none" and tag == "643" else 120
            return {b"interval": interval, b"peers": first.address}

        job.announce = announce
        tiers = [[job.url], [udp.url], [unused.url]]
        if role == "none":
            # Neither a periodic repeat nor another URL returning the live peer is useful.
            tiers.insert(1, [job.url.replace("fixture=643", "fixture=duplicate")])
        with engine(folder, *NATIVE) as (call, _):
            gid = start(job, call, tiers)
            wait(lambda: backup.requests, 7)
            ports = {int(p["port"]) for p in call("getPeers", gid)}
            assert ports == {first.port, backup.port}, ports
            size = len(job.data)
            prior = {"none": 0, "first": job.size, "odd": 2 * job.size}[role]
            verified = job.size if role == "first" else 0
            assert udp.events == [("started", prior, size - verified)], udp.events
            assert udp.announces[0][0] - history[0][2] >= 1.95
            if role == "none":
                assert sum(t == "duplicate" and e == "started" for t, e, _ in history) == 1
                assert any(e == "update" for _, e, _ in history)
            backup.commands.put("finish")
            wait(lambda: status(call, gid, "complete"), 6)
            verify(folder / "source.bin", job.data)
            assert first.connections == backup.connections == 1 and not unused.connects
            assert not set(first.requests).intersection(backup.requests)
            assert len(first.requests) + len(backup.requests) == (size + BLOCK - 1) // BLOCK
            assert udp.events[1:] == [("completed", size, 0), ("stopped", size, 0)]
            print("live shortage", role, "primary and backup blocks", len(first.requests), len(backup.requests),
                  flush=True)


def rotate_peer(root, mode):
    # A full swarm can already have another candidate, or learn one later.
    folder = root / ("rotate-" + mode)
    limit = {"queue": 4, "refresh": 2, "udp": 1}[mode]
    options = [] if limit == 4 else [f"--bt-max-peers={limit}"]
    with source(folder, "empty") as job, tracker(job, "expiry", "::1") as udp, tracker(job) as unused:
        first = IdleSeed(job, "127.0.0.1", "odd" if mode == "refresh" else "first")
        first.commands.put("finish")
        old = [first] + [IdleSeed(job, "127.0.0.1", "none") for _ in range(limit - 1)]
        backup = MeteredSeed(job, "::1" if mode == "udp" else "127.0.0.1", "plain")
        job.seeds.extend([*old, backup])
        original, history = job.announce, []

        def announce(values, server):
            original(values, server)
            history.append((job.events[-1][0], time.monotonic()))
            peers = b"".join(p.address for p in old)
            if mode == "queue" or (mode == "refresh" and history[-1][0] == "update"):
                peers += backup.address
            return {b"interval": 1 if mode == "refresh" else 120, b"peers": peers}

        job.announce = announce
        with engine(folder, *NATIVE, *options) as (call, _):
            gid = start(job, call, [[job.url], [udp.url], [unused.url]])
            wait(lambda: backup.requests, 7)
            assert time.monotonic() - history[0][1] >= 1.95
            ports = {int(p["port"]) for p in call("getPeers", gid)}
            assert len(ports) == limit and backup.port in ports, ports
            if limit > 1:
                assert first.port in ports and not udp.connects, ports
            else:
                assert udp.events == [("started", job.size, len(job.data) - job.size)], udp.events
            if mode == "refresh":
                assert any(event == "update" for event, _ in history)
            backup.commands.put("finish")
            wait(lambda: status(call, gid, "complete"), 6)
            verify(folder / "source.bin", job.data)
            assert all(p.connections == 1 for p in job.seeds) and not unused.connects
            assert len(first.requests) == (32 if mode == "refresh" else 16)
            assert not set(first.requests).intersection(backup.requests)
            assert len(first.requests) + len(backup.requests) == (len(job.data) + BLOCK - 1) // BLOCK
            assert [ev for ev, _ in history if ev != "update"] == ["started", "completed", "stopped"]
            if mode == "udp":
                assert udp.events[1:] == [("completed", len(job.data), 0), ("stopped", len(job.data), 0)]
            print("rotated one idle peer", mode, len(first.requests), len(backup.requests), flush=True)


def keep_exchange(root):
    # A late HAVE supplies the first piece. The same peer then downloads from
    # us, pausing between requests longer than the rotation grace period.
    folder = root / "keep-exchange"
    with source(folder, "empty") as job, tracker(job) as unused:
        first = IdleSeed(job, "127.0.0.1", "none")
        backup = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.extend((first, backup))
        backup.commands.put("finish")
        release = threading.Event()

        def serve(conn):
            greeting = read(conn, 68)
            conn.sendall(greeting[:20] + bytes(8) + job.digest + b"R" * 20 + frame(5, bytes(1)) + frame(1))
            assert read(conn, 5) == frame(2)
            if not release.wait(6):
                return
            conn.sendall(frame(4, bytes(4)))
            for _ in range(job.size // BLOCK):
                index, offset, length = request(conn)
                assert index == 0 and offset + length <= job.size
                send_piece(conn, index, offset, job.data[offset:offset + length])
            assert read(conn, 9) == frame(4, bytes(4))
            conn.sendall(frame(2))
            assert read(conn, 5) == frame(1)
            for offset in (0, BLOCK):
                if offset:
                    time.sleep(2.5)
                conn.sendall(frame(6, struct.pack("!III", 0, offset, BLOCK)))
                expected = frame(7, struct.pack("!II", 0, offset) + job.data[offset:offset + BLOCK])
                assert read(conn, len(expected)) == expected
            assert not backup.connections
            conn.sendall(frame(3))
            assert read(conn, 5) == frame(0)
            job.done.wait(8)

        first.serve = serve
        with engine(folder, *NATIVE, "--bt-max-peers=1") as (call, _):
            gid = start(job, call, [[job.url], [unused.url]])
            wait(lambda: call("getPeers", gid), 5)
            release.set()
            final = wait(lambda: status(call, gid, "complete"), 10)
            verify(folder / "source.bin", job.data)
            assert int(final["uploadLength"]) == 2 * BLOCK, final
            assert first.connections == backup.connections == 1 and not unused.connects
            assert backup.requests and all(i != 0 for i, _ in backup.requests)
            print("preserved reciprocal peer until not interested", flush=True)


def resume_probe(root, case):
    # Re-arm after a useful piece runs out or a choke ends. The old request
    # may still be unwinding when both control messages arrive together.
    folder = root / case
    with source(folder) as job, tracker(job, "hold") as held, tracker(job) as unused:
        original = job.announce
        release = threading.Event()

        def announce(values, server):
            reply = original(values, server)
            reply[b"interval"] = 120
            return reply

        def serve(conn):
            greeting = read(conn, 68)
            conn.sendall(greeting[:20] + bytes(8) + job.digest + b"H" * 20 + frame(5, bytes(1)) + frame(1))
            assert read(conn, 5) == frame(2)
            if not release.wait(9):
                return
            if case == "choke-unchoke":
                conn.sendall(frame(0) + frame(1))
            else:
                conn.sendall(frame(4, bytes(4)))
                for _ in range(job.size // BLOCK):
                    index, offset, length = request(conn)
                    assert index == 0 and offset + length <= job.size
                    send_piece(conn, index, offset, job.data[offset:offset + length])
            job.done.wait(10)

        job.announce = announce
        job.seeds[0].serve = serve
        with engine(folder, *NATIVE, "--bt-tracker-timeout=30") as (call, _):
            gid = start(job, call, [[job.url], [held.url], [unused.url]])
            wait(lambda: held.announces, 7)
            sent = time.monotonic()
            release.set()
            wait(lambda: len(held.announces) == 2, 7)
            assert held.announces[-1][0] - sent >= 1.95
            prior = job.size if case == "late-have" else 0
            assert held.events[-1] == ("started", prior, len(job.data) - prior), held.events
            assert len(call("getPeers", gid)) == 1 and not unused.connects
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            assert job.seeds[0].connections == 1 and not unused.connects
            print(case, "interrupted probe and restarted grace period", flush=True)


def paced_source(root):
    folder = root / "paced-source"
    with source(folder) as job, tracker(job) as unused:
        with engine(folder, *NATIVE, "--max-download-limit=16K") as (call, _):
            gid = start(job, call, [[job.url], [unused.url]])
            wait(lambda: len(job.seeds[0].requests) >= 4, 8)
            assert not unused.connects
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            assert not unused.connects
            print("no early probe while rate limited", flush=True)


def interrupt_probe(root, action, mode):
    folder, port = root / (mode + "-" + action), free_port()
    with source(folder, "empty") as job, tracker(job, "hold") as held, tracker(job) as unused:
        original, http = job.announce, []
        peers = b""
        if mode != "probe":
            seed = IdleSeed(job, "127.0.0.1", "plain" if mode == "spent" else "none")
            job.seeds.append(seed)
            if mode == "spent":
                seed.commands.put("disconnect")
            peers = seed.address

        def announce(values, server):
            original(values, server)
            http.append(job.events[-1])
            return {b"interval": 1800, b"peers": b"" if values["fixture"] == ["empty"] else peers}

        job.announce = announce
        tiers = [[job.url], [held.url], [unused.url]]
        options = []
        if mode == "full":
            options.append("--bt-max-peers=1")
            tiers[1:1] = [[job.url.replace("fixture=643", "fixture=" + tag)] for tag in ("empty", "duplicate")]
        with engine(folder, *NATIVE, *options, "--bt-tracker-timeout=30", listen=port) as (call, _):
            gid = start(job, call, tiers)
            wait(lambda: held.announces, 5)
            if mode == "full":
                assert [int(p["port"]) for p in call("getPeers", gid)] == [seed.port]
            size = len(job.data)
            if action == "incoming":
                # A verified incoming handshake must unblock discovery before the probe times out.
                with socket.create_connection(("127.0.0.1", port), timeout=4) as sock:
                    sock.sendall(hello(job.digest.hex()))
                    assert read(sock, 68)[28:48] == job.digest
                    assert read(sock, 5) == frame(2)
                    sock.sendall(frame(5, b"\xf8") + frame(1))
                    assert request(sock) == (0, 0, BLOCK)
                    call("pause", gid)
                    wait(lambda: status(call, gid, "paused"), 4)
            else:
                call(action, gid)
                wait(lambda: status(call, gid, "paused" if action == "pause" else "removed"), 4)
                if mode == "probe":
                    assert not (folder / "source.bin").exists()
            if mode != "probe":
                assert seed.connections == 1 and bool(seed.requests) == (mode == "spent")
            registrations = 3 if mode == "full" else 1
            assert http == [("started", 0, size)] * registrations + [("stopped", 0, size)] * registrations, http
            assert held.events == [("started", 0, size)] and not unused.connects, held.events
            print(folder.name, "during stalled backup probe", flush=True)


def timeout(root):
    folder = root / "timeout"
    with source(folder) as job, tracker(job, "silent") as udp:
        original, started = job.announce, []

        def announce(values, server):
            started.append(time.monotonic())
            return original(values, server)

        job.announce = announce
        with engine(folder, *NATIVE, "--bt-tracker-timeout=1") as (call, _):
            gid = start(job, call, [[udp.url], [job.url]])
            wait(lambda: status(call, gid, "complete"), 9)
            assert len(udp.connects) == 1 and started[0] - udp.connects[0][0] >= .9
            job.check_transfer(len(job.data))
            verify(folder / "source.bin", job.data)
            print("UDP timeout to HTTP", flush=True)


def cancel(root, action):
    folder = root / action
    with source(folder) as job, tracker(job, "hold") as udp:
        entered, release = threading.Event(), threading.Event()

        def hold(values, server):
            entered.set()
            release.wait(10)
            return {b"failure reason": b"busy"}

        job.announce = hold
        with engine(folder, *NATIVE, "--bt-tracker-timeout=30") as (call, _):
            try:
                if action == "pause":
                    gid = start(job, call, [[udp.url], [job.url]])
                    wait(lambda: udp.announces, 5)
                else:
                    gid = start(job, call, [[job.url], [udp.url]])
                    assert entered.wait(5)
                call(action, gid)
                wait(lambda: status(call, gid, "paused" if action == "pause" else "removed"), 3)
                if action == "pause":
                    assert not entered.is_set()
                else:
                    assert not udp.connects
                assert not job.events
            finally:
                release.set()
            print(action, "during discovery without contacting the backup", flush=True)


def handoff(root):
    # HTTP supplies the seed. Its first refresh fails, so UDP registers
    # mid-transfer. Keep both registrations across the handoff to seeding.
    folder, port = root / "handoff", free_port()
    with source(folder, "empty") as job, tracker(job, host="::1") as udp, socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        unused.listen()
        server = f"127.0.0.1:{unused.getsockname()[1]}"
        tiers = [[f"ws://{server}/first"], [job.url, f"wss://{server}/second"], [udp.url]]
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        original, http, identities = job.announce, [], set()

        def announce(values, server):
            reply = original(values, server)
            identities.add((job.peer_id, int(values["port"][0])))
            event, down, left = job.events[-1]
            http.append((event, down, left, int(values["uploaded"][0])))
            if event == "started":
                return {b"interval": 1, b"peers": [{b"ip": b"127.0.0.1", b"port": seed.port}]}
            if event == "update" and (left or not udp.reported_upload.is_set()):
                return {b"failure reason": b"busy"}
            return reply

        job.announce = announce
        with engine(folder, "--bt-backend=native", "--seed-time=2", listen=port) as (call, _):
            gid = start(job, call, tiers)
            wait(lambda: seed.requests, 6)
            seed.commands.put("block")
            size = len(job.data)
            wait(lambda: any(e[1:] == (BLOCK, size) for e in udp.events), 7)
            assert udp.events[0][0] == "started" and udp.identity[2] == port
            seed.commands.put("finish")
            wait(lambda: resume.seeding(call, gid), 8)
            with peer(port, job.digest.hex()) as sock:
                block(sock, job.data)
            assert udp.reported_upload.wait(6), udp.events
            wait(lambda: ("update", size, 0, BLOCK) in http, 6)
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            assert identities == {(udp.identity[0], port)}
            assert seed.connections == 1
            for events in (udp.events, [e[:3] for e in http]):
                assert [e for e in events if e[0] not in ("started", "update")] == [
                    ("completed", size, 0), ("stopped", size, 0)], events
                assert sum(e[0] == "started" for e in events) == 1, events
            assert udp.uploads[-1] == http[-1][3] == BLOCK
            verify(folder / "source.bin", job.data)
            check_list(call, gid, tiers)
        with engine(folder, "--bt-backend=native", "--seed-time=2", restore=(gid,)) as (call, _):
            wait(lambda: status(call, gid, "paused"), 4)
            check_list(call, gid, tiers)
        unused.setblocking(False)
        try:
            conn, addr = unused.accept()
        except BlockingIOError:
            pass
        else:
            conn.close()
            raise AssertionError(("unexpected WebSocket connection", addr))
        print("HTTP to UDP, seeding and restore without WebSocket connections", flush=True)


def lost_acks(root):
    folder = root / "lost-acks"
    with source(folder, "empty") as job, tracker(job, "primary") as udp:
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        original, http, release = job.announce, [], threading.Event()

        def announce(values, server):
            reply = original(values, server)
            http.append(job.events[-1])
            if http[-1][0] in ("completed", "stopped"):
                release.wait(10)
            return reply

        job.announce = announce
        with engine(folder, *NATIVE, "--bt-tracker-timeout=40") as (call, _):
            try:
                gid = start(job, call, [[udp.url], [job.url]])
                wait(lambda: seed.requests and http, 6)
                seed.commands.put("finish")
                wait(lambda: status(call, gid, "complete"), 7)
                size = len(job.data)
                for events in (udp.events, http):
                    assert events[0] == ("started", 0, size), events
                    assert events[-2:] == [("completed", size, 0), ("stopped", size, 0)], events
                # Each final event shares its one-second budget across both URLs.
                elapsed = time.monotonic() - udp.announces[-2][0]
                verify(folder / "source.bin", job.data)
                assert 1.7 <= elapsed < 3.8, elapsed
                print("UDP and HTTP final events without replies", round(elapsed, 2), flush=True)
            finally:
                release.set()


def untrusted(root, pair):
    folder = root / "untrusted"
    with source(folder) as job, secure(job, pair) as tls, tracker(job) as udp:
        with engine(folder, *NATIVE) as (call, _):
            gid = start(job, call, [[tls.url], [udp.url], [job.url]])
            wait(lambda: status(call, gid, "complete"), 9)
            wait(lambda: tls.failures, 3)
            assert not tls.requests and job.events == udp.events, (tls.requests, job.events)
            job.check_transfer(len(job.data))
            verify(folder / "source.bin", job.data)
            print("untrusted HTTPS to UDP without HTTP requests", flush=True)


def tiers(root, pair):
    folder = root / "tiers"
    with source(folder, "empty") as job, secure(job, pair, "::1") as tls, tracker(job) as udp:
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        history, identities = [], set()
        original, handle = job.announce, udp.handle

        # Fail both members of the shuffled tier, then accept its second
        # member on retry. The next refresh must prefer the promoted URL.
        def record(tag, event):
            history.append((tag, event, time.monotonic()))
            return tag != "https" and len(history) <= 4

        def datagram(data, src):
            if len(data) >= 98:
                event = ("update", "completed", "started", "stopped")[struct.unpack_from("!I", data, 80)[0]]
                udp.case = "malformed" if record("udp", event) else "normal"
            handle(data, src)

        def announce(values, server):
            tag = "https" if server is tls else "http"
            identities.add((values["peer_id"][0].encode("latin1"), int(values["port"][0])))
            if record(tag, values.get("event", ["update"])[0]):
                return {b"failure reason": b"busy"}
            reply = original(values, server)
            if server is tls:
                reply[b"min interval"] = 2
            return reply

        udp.handle, job.announce = datagram, announce
        tiers = [[job.url, udp.url], [tls.url]]
        with engine(folder, *NATIVE, f"--ca-certificate={pair[0]}") as (call, _):
            gid = start(job, call, tiers)
            wait(lambda: seed.requests and len(history) >= 6, 10)
            first, preferred = history[0][0], history[1][0]
            assert {first, preferred} == {"http", "udp"}, history
            assert [(tag, event) for tag, event, _ in history[:6]] == [
                (first, "started"), (preferred, "started"), ("https", "started"),
                (first, "started"), (preferred, "started"), (preferred, "update")], history
            assert history[3][2] - history[2][2] >= 1.95, history
            assert history[5][2] - history[4][2] >= .95, history
            check_list(call, gid, tiers)
            seed.commands.put("finish")
            wait(lambda: status(call, gid, "complete"), 8)
            for event in ("completed", "stopped"):
                assert [tag for tag, ev, _ in history if ev == event] == [preferred, "https"], history
            assert identities == {(udp.identity[0], udp.identity[2])}
            check_requests(tls, None)
            check_list(call, gid, tiers)
            verify(folder / "source.bin", job.data)
            print("mixed tier, HTTPS backup, promoted", preferred, flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        filtered(root)
        dictionaries(root, False)
        dictionaries(root, True)
        for udp_first in (False, True):
            empty_first(root, udp_first)
        empty_intervals(root, False)
        empty_intervals(root, True)
        empty_promotion(root)
        for case in ("refused", "same-list", "zero-cut", "udp-cut"):
            exhausted_batch(root, case)
        for case in ("default", "refused", "pause", "remove"):
            refill(root, case)
        repeated_endpoint(root)
        full_batch(root)
        discovery_limit(root)
        for role in ("none", "first", "odd"):
            live_shortage(root, role)
        for mode in ("queue", "refresh", "udp"):
            rotate_peer(root, mode)
        keep_exchange(root)
        for case in ("late-have", "choke-unchoke"):
            resume_probe(root, case)
        paced_source(root)
        for action in ("incoming", "pause", "remove"):
            for mode in ("probe", "spent", "live"):
                interrupt_probe(root, action, mode)
            if action != "incoming":
                interrupt_probe(root, action, "full")
        timeout(root)
        cancel(root, "pause")
        cancel(root, "remove")
        handoff(root)
        lost_acks(root)
        if shutil.which("openssl"):
            pair = certificate(root, "loopback", "IP:127.0.0.1,IP:::1")
            for udp_first in (False, True):
                empty_first(root, udp_first, pair)
            untrusted(root, pair)
            tiers(root, pair)
        else:
            print("OpenSSL CLI unavailable, omitting mixed HTTPS cases")
