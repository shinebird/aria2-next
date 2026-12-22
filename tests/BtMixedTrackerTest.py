"""Mixed native tracker tiers, failover and final events on loopback."""
from pathlib import Path
import shutil
import socket
import struct
import tempfile
import threading
import time

from BtBackendTest import (BLOCK, MeteredSeed, NATIVE, announce_list, engine, free_port,
                           resume, source, status, verify, wait)
from BtContinueTest import block, peer
from BtHttpsTrackerTest import certificate, check_requests, secure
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
        timeout(root)
        cancel(root, "pause")
        cancel(root, "remove")
        handoff(root)
        lost_acks(root)
        if shutil.which("openssl"):
            pair = certificate(root, "loopback", "IP:127.0.0.1,IP:::1")
            untrusted(root, pair)
            tiers(root, pair)
        else:
            print("OpenSSL CLI unavailable, omitting mixed HTTPS cases")
