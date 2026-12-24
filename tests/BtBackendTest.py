"""Engine integration using loopback trackers, independent peers and the real RPC client."""
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import http.server
import os
from pathlib import Path
from queue import Empty, Queue
import socket
import subprocess
import sys
import tempfile
import threading
import time

import BtResumeTest as resume
from BitTorrentTransferTest import (BODY, COMMON, DATA, EXE, TAIL, Tracker, free_port, notifications,
                                    seeder, torrent, wait)
from BtResumeTest import engine, row, status, verify
from BtSingleFileTest import BLOCK, metadata
from BtSwarmTest import Job, Seed, tracker
from TorrentTest import encode

# Leave the reference seeder's IPv4 interface flags intact.
FLAGS = [arg for arg in COMMON if not arg.startswith(("--disable-ipv6", "--interface"))]
resume.COMMON = FLAGS
NATIVE = ["--seed-time=0", "--bt-backend=native"]


class Download(Job):
    def __init__(self, *args):
        super().__init__(*args)
        self.exchange = True

    def announce(self, values, server):
        key = values["info_hash"][0].encode("latin1")
        if key == getattr(self, "empty_hash", None):
            return {b"interval": 120, b"peers": b""}
        assert key == self.digest
        self.peer_id = values["peer_id"][0].encode("latin1")
        assert len(self.peer_id) == 20 and values["compact"] == ["1"]
        event = values.get("event", ["update"])[0]
        self.events.append((event, int(values["downloaded"][0]), int(values["left"][0])))
        return {b"interval": 1,
                b"peers": b"".join(s.address for s in self.seeds if s.family == socket.AF_INET),
                b"peers6": b"".join(s.address for s in self.seeds if s.family == socket.AF_INET6)}

    def check_transfer(self, initial, received=None, left=0, start=0):
        # A slow or rate-limited transfer can span any number of announce intervals.
        events = self.events[start:]
        received = initial if received is None else received
        assert events[0] == ("started", 0, initial), events
        closing = [("stopped", received, left)]
        if not left:
            closing.insert(0, ("completed", received, 0))
        assert events[-len(closing):] == closing, events
        previous, remaining = 0, initial
        for event, down, missing in events[1:-len(closing)]:
            assert event == "update" and previous <= down <= received, events
            assert left <= missing <= remaining, events
            previous, remaining = down, missing

    def add(self, call, **options):
        raw = self.prefix.with_suffix(".torrent").read_bytes()
        return call("addTorrent", base64.b64encode(raw).decode(), [], options)


@contextmanager
def source(root, case="plain", ipv6=False):
    root.mkdir()
    with tracker(ipv6) as (server, base):
        job = Download(root, 0, case, base, False)
        server.jobs.append(job)
        try:
            yield job
        finally:
            job.close()


class MeteredSeed(Seed):
    """Hold responses until the test releases a known number of 16 KiB blocks."""
    def __init__(self, job, host, role):
        self.commands = Queue()
        self.free = False
        super().__init__(job, host, role)

    def send_block(self, conn, index, off, part):
        while not self.free:
            if self.job.done.is_set():
                raise EOFError
            try:
                action = self.commands.get(timeout=.1)
            except Empty:
                continue
            if action == "disconnect":
                raise EOFError
            if action == "duplicate":
                super().send_block(conn, index, off, part)
            self.free = action == "finish"
            break
        super().send_block(conn, index, off, part)


def peer_rates(root):
    folder = root / "peer-rates"
    with source(folder, "empty", True) as job, engine(folder, *NATIVE) as (call, _):
        v4 = MeteredSeed(job, "127.0.0.1", "even")
        v6 = MeteredSeed(job, "::1", "odd")
        job.seeds.extend([v4, v6])
        gid = job.add(call)
        reads = 0

        def rates():
            nonlocal reads
            peers = call("getPeers", gid)
            reads += 1
            assert all(p["uploadSpeed"] == "0" for p in peers)
            by_ip = {p["ip"]: int(p["downloadSpeed"]) for p in peers}
            return (by_ip["127.0.0.1"], by_ip["::1"]) if len(by_ip) == 2 else None

        def task_speed():
            return int(call("tellStatus", gid, ["downloadSpeed"])["downloadSpeed"])

        def pulse(fast, slow):
            # Drop-in duplicate frame must not count towards the faster peer's rate.
            for action in ("duplicate", "block", "block", "block"):
                fast.commands.put(action)
            slow.commands.put("block")
            end = time.monotonic() + 6
            observed = []
            while time.monotonic() < end:
                pair = rates()
                if pair and (not observed or observed[-1] != pair):
                    observed.append(pair)
                if pair and min(pair) > 0:
                    hi, lo = pair if fast is v4 else pair[::-1]
                    if 0 <= hi - 4 * lo <= 3:
                        # Integer truncation can cost the sum of the two peers one byte/s.
                        total = task_speed()
                        if 0 <= total - sum(pair) <= 1:
                            print("peer rates IPv4 IPv6 task", *pair, total, flush=True)
                            return
                time.sleep(.025)
            raise AssertionError((observed, job.events))

        wait(lambda: rates() == (0, 0))
        # Synchronize to a real engine update, even when startup was mid-window.
        v4.commands.put("block")
        wait(task_speed, 6)
        initial = rates()
        print("first peer rates", initial, flush=True)
        assert initial and initial[0] > 0 and initial[1] == 0, initial
        pulse(v4, v6)
        pulse(v6, v4)
        wait(lambda: rates() == (0, 0), 6)
        v4.commands.put("block")
        wait(lambda: (pair := rates()) and pair[0] > 0, 6)
        for seed in job.seeds:
            seed.commands.put("disconnect")
        wait(lambda: min(v4.connections, v6.connections) >= 2 and rates() == (0, 0), 8)
        v6.commands.put("block")
        wait(lambda: (pair := rates()) and pair[1] > 0 and pair[0] == 0 and task_speed() > 0, 6)
        call("pause", gid)
        paused = wait(lambda: status(call, gid, "paused"))
        assert paused["downloadSpeed"] == "0", paused
        assert call("tellWaiting", 0, 1, ["gid", "downloadSpeed"]) == [
            {"gid": gid, "downloadSpeed": "0"}]
        assert call("getPeers", gid) == []
        for seed in job.seeds:
            seed.commands.put("disconnect")
        call("unpause", gid)
        wait(lambda: min(v4.connections, v6.connections) >= 3 and rates() == (0, 0), 8)
        assert task_speed() == 0
        for seed in job.seeds:
            seed.commands.put("finish")
        wait(lambda: status(call, gid, "complete"))
        assert call("getPeers", gid) == []
        verify(folder / "source.bin", job.data)
        print("swap, duplicate blocks, idle, reconnect, pause and resume passed, queries", reads, flush=True)


def stopped_rates(root):
    folder = root / "stopped-rates"
    folder.mkdir()
    with tracker(False) as (server, base), ExitStack() as stack:
        for index, case in enumerate(("plain", "empty")):
            job = Download(folder, index, case, base, False)
            server.jobs.append(job)
            stack.callback(job.close)
        quick, held = server.jobs
        seed = MeteredSeed(held, "127.0.0.1", "plain")
        held.seeds.append(seed)
        with engine(folder, *NATIVE) as (call, _):
            first = quick.add(call)
            wait(lambda: status(call, first, "complete"))
            second = held.add(call)
            # A real sample on the second task must not revive the first task's speed.
            seed.commands.put("block")
            wait(lambda: int(call("tellStatus", second, ["downloadSpeed"])["downloadSpeed"]) > 0, 6)
            completed = status(call, first, "complete")
            assert completed["downloadSpeed"] == "0", completed
            call("remove", second)
            removed = wait(lambda: status(call, second, "removed"))
            assert removed["downloadSpeed"] == "0", removed
            stopped = call("tellStopped", 0, 2, ["gid", "status", "downloadSpeed"])
            assert stopped == [{"gid": first, "status": "complete", "downloadSpeed": "0"},
                               {"gid": second, "status": "removed", "downloadSpeed": "0"}], stopped
        verify(folder / "source.bin", quick.data)
        print("completed and removed tasks retained zero download speed", flush=True)


def cli(root):
    folder = root / "cli"
    with source(folder, "dual", True) as job:
        args = [EXE, *FLAGS, "--resume-db=state.db", f"--listen-port={free_port()}",
                "-T", job.prefix.with_suffix(".torrent")]
        bad = subprocess.run([*args, "--bt-backend=unknown"], cwd=folder, capture_output=True, timeout=10)
        assert bad.returncode != 0 and not job.events
        result = subprocess.run([*args, *NATIVE], cwd=folder, capture_output=True, timeout=20)
        assert result.returncode == 0, (result, job.events)
        job.check_transfer(len(job.data))
        assert all(seed.requests for seed in job.seeds)
        verify(folder / "source.bin", job.data)
        print("CLI IPv6 tracker and split IPv4/IPv6 content passed", flush=True)


def failed_transfer(root):
    folder = root / "failed"
    with source(folder, "empty") as job:
        target = folder / "source.bin"
        target.write_bytes(b"existing contents")
        args = [EXE, *FLAGS, *NATIVE, "--resume-db=state.db", f"--listen-port={free_port()}",
                "--allow-overwrite=true", "-T", job.prefix.with_suffix(".torrent")]
        result = subprocess.run(args, cwd=folder, capture_output=True, timeout=14)
        assert result.returncode and b"Tracker discovery exhausted" in result.stdout + result.stderr, result
        assert [e[0] for e in job.events] == ["started", "update", "update", "stopped"], job.events
        assert target.read_bytes() == b"existing contents"
        assert checkpoint(folder)[1] == 0
        print("exhausted discovery retained native ownership and existing contents", flush=True)


def announce_list(job, tiers):
    path = job.prefix.with_suffix(".torrent")
    raw = path.read_bytes()
    urls = [[url.encode() for url in tier] for tier in tiers]
    # Leave the original top-level announce in place to detect accidental use.
    path.write_bytes(raw.replace(b"4:info", b"13:announce-list" + encode(urls) + b"4:info", 1))


def tiers(root):
    folder = root / "tiers"
    with source(folder, "empty") as job, tracker(True) as (backup, base):
        backup.jobs.append(job)
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        a, b = (job.url.replace("fixture=643", "fixture=" + tag) for tag in ("a", "b"))
        excluded = "https://[::1]/excluded"
        announce_list(job, [[excluded], [a, b, a], [b]])
        extra = base + "/announce/0?fixture=c"
        history = []
        identities = set()
        original = job.announce

        def announce(values, server):
            tag = values["fixture"][0]
            event = values.get("event", ["update"])[0]
            identities.add((values["peer_id"][0], values["port"][0]))
            history.append((tag, event, time.monotonic()))
            reply = original(values, server)
            # Both upper-tier URLs fail once. On the next round only the second
            # succeeds, so it must become the preferred URL regardless of shuffle.
            if tag != "c" and len(history) <= 4:
                return {b"failure reason": b"retry"}
            if tag == "c":
                reply[b"min interval"] = 2 if event == "started" else 60
            return reply

        job.announce = announce
        with engine(folder, "--bt-backend=native", "--seed-time=1") as (call, _):
            gid = job.add(call, **{"bt-exclude-tracker": excluded, "bt-tracker": extra})
            assert call("tellStatus", gid, ["btBackend"]) == {"btBackend": "native"}
            wait(lambda: seed.requests)
            seed.commands.put("block")
            wait(lambda: len(history) >= 6, 9)
            first, preferred = history[0][0], history[1][0]
            assert {first, preferred} == {"a", "b"}, history
            assert [(tag, event) for tag, event, _ in history[:6]] == [
                (first, "started"), (preferred, "started"), ("c", "started"),
                (first, "started"), (preferred, "started"), (preferred, "update")], history
            assert history[3][2] - history[2][2] >= 1.95, history
            assert history[5][2] - history[4][2] >= .95, history
            assert job.events[5] == ("update", BLOCK, len(job.data)), job.events
            assert seed.connections == 1
            seed.commands.put("finish")
            wait(lambda: resume.seeding(call, gid), 8)
            wait(lambda: any(e == ("update", len(job.data), 0) for e in job.events), 6)
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            assert len(identities) == 1, history
            for event in ("completed", "stopped"):
                assert sorted(tag for tag, ev, _ in history if ev == event) == sorted([preferred, "c"]), history
            completed = next(i for i, h in enumerate(history) if h[1] == "completed")
            assert not any(ev == "started" for _, ev, _ in history[completed:]), history
            assert all(left == 0 and down == len(job.data)
                       for _, down, left in job.events[completed:]), job.events
            verify(folder / "source.bin", job.data)
        print("dual-stack tracker tiers, promotion, periodic updates and seed handoff", history, flush=True)


def tracker_recovery(root):
    folder = root / "tracker-recovery"
    with source(folder, "dual") as job:
        original = job.announce
        failures, recovered = {}, {}

        def announce(values, server):
            reply = original(values, server)
            event, _, left = job.events[-1]
            if event == "started":
                # The first source only has even pieces. A periodic update must
                # supply the other source without replacing the existing peer.
                reply.pop(b"peers6")
            elif event == "update":
                seeding = left == 0
                if seeding not in failures:
                    failures[seeding] = time.monotonic()
                    return {b"failure reason": b"try later"}
                recovered.setdefault(seeding, time.monotonic())
            return reply

        job.announce = announce
        with engine(folder, "--bt-backend=native", "--seed-time=1") as (call, _):
            gid = job.add(call)
            wait(lambda: resume.seeding(call, gid), 9)
            wait(lambda: True in recovered, 6)
            assert resume.seeding(call, gid)
            assert all(peer.connections == 1 and peer.requests for peer in job.seeds)
            assert all(recovered[s] - failures[s] >= .95 for s in (False, True)), job.events
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            assert [event for event, _, _ in job.events if event != "update"] == [
                "started", "completed", "stopped"], job.events
            verify(folder / "source.bin", job.data)
        print("tracker outage and recovery during download and seeding", job.events, flush=True)


def tracker_cancel(root):
    folder = root / "tracker-cancel"
    with source(folder, "empty") as job:
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        entered, release = threading.Event(), threading.Event()
        original = job.announce

        def announce(values, server):
            reply = original(values, server)
            if "event" not in values:
                entered.set()
                release.wait(10)
            return reply

        job.announce = announce
        with engine(folder, *NATIVE, "--bt-tracker-timeout=20") as (call, _):
            gid = job.add(call, **{"bt-tracker": job.url + "backup"})
            try:
                wait(lambda: seed.requests)
                assert entered.wait(5), job.events
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"), 3)
                assert [e[0] for e in job.events] == ["started", "update", "stopped"], job.events
            finally:
                release.set()
        print("paused during an in-flight refresh without starting a backup", flush=True)


def dht_policy(root):
    # Inspect paused tasks without ever starting a public DHT or a libtorrent session.
    for i, flags in enumerate([["--enable-dht=true"], ["--enable-dht6=true"],
                               ["--enable-dht=true", "--enable-dht6=true"]]):
        folder = root / f"dht-policy-{i}"
        with source(folder) as job, engine(folder, *NATIVE, *flags, "--dht-file-path=local.dat",
                                           "--dht-file-path6=local6.dat") as (call, _):
            key = job.add(call, pause="true")
            assert status(call, key, "paused")["btBackend"] == "native"
            job_info = {b"length": 1, b"piece length": BLOCK, b"pieces": hashlib.sha1(b"x").digest()}
            for name, expected in (("absent", "native"), ("filtered", "native"),
                                   ("legacy", "libtorrent"), ("private", "libtorrent"),
                                   ("ws", "libtorrent"), ("wss", "libtorrent")):
                info = {**job_info, b"name": name.encode()}
                data, opts = {b"info": info}, {"pause": "true"}
                if name == "legacy":
                    opts["bt-backend"] = "libtorrent"
                elif name == "private":
                    info[b"private"] = 1
                elif name == "filtered":
                    data[b"announce"] = job.url.encode()
                    opts["bt-exclude-tracker"] = "*"
                elif name in ("ws", "wss"):
                    data[b"announce"] = f"{name}://127.0.0.1:1/announce".encode()
                gid = call("addTorrent", base64.b64encode(encode(data)).decode(), [], opts)
                paused = status(call, gid, "paused")
                assert paused["btBackend"] == expected, paused
                if expected == "native":
                    assert paused["bittorrent"]["announceList"] == []
            for j, (suffix, options, backend) in enumerate([
                    ("", {}, "native"), ("&tr=" + job.url, {}, "native"),
                    ("&tr=" + job.url, {"bt-exclude-tracker": "*"}, "native"),
                    ("&tr=udp://127.0.0.1:1/announce", {}, "native"),
                    ("&tr=ws://127.0.0.1:1/announce", {}, "libtorrent"),
                    ("&tr=wss://127.0.0.1:1/announce", {}, "libtorrent"),
                    ("&x.pe=127.0.0.1:5000", {}, "native"),
                    ("&ws=http://127.0.0.1:1/sample", {}, "libtorrent"),
                    ("", {"bt-backend": "libtorrent"}, "libtorrent")]):
                uri = "magnet:?xt=urn:btih:" + f"{j + 10:02x}" * 20 + suffix
                parent = call("addUri", [uri], {"pause": "true", **options})
                state = status(call, parent, "paused")
                assert state["btBackend"] == backend, (i, j, state)
            assert not list(folder.glob("local*.dat"))

    for i, addr in enumerate(("127.0.0.1", "::ffff:127.0.0.1", "ff02::1", "::1")):
        folder = root / f"dht-bind-{i}"
        with source(folder) as job, engine(folder, *NATIVE, "--enable-dht6=true",
                                           f"--dht-listen-addr6={addr}",
                                           "--dht-file-path6=local6.dat") as (call, _):
            raw = base64.b64encode(job.prefix.with_suffix(".torrent").read_bytes()).decode()
            options = {"pause": "true"}
            if addr == "::1":
                options["bt-backend"] = "libtorrent"
            call("addTorrent", raw, [], options, error=True)
            assert not (folder / "local6.dat").exists()


def fallback(root):
    folder = root / "fallback"
    with source(folder) as job, engine(folder, "--seed-time=0") as (call, _):
        # Check the effective tracker list and the distinct WebSeed URLs.
        url = "http://127.0.0.1:1/source"
        for i, (links, extra, expected) in enumerate([
                ([url], {}, "native"),
                ([url], {"bt-exclude-tracker": "*"}, "native"),
                ([url, url], {"bt-exclude-tracker": "*"}, "native"),
                ([url, url + "2"], {"bt-exclude-tracker": "*"}, "native"),
                ([], {"bt-exclude-tracker": "*"}, "libtorrent")]):
            raw, _ = torrent(f"web{i}", job.data, job.url)
            opts = {"bt-backend": "native", "pause": "true", **extra}
            key = call("addTorrent", base64.b64encode(raw).decode(), links, opts)
            assert status(call, key, "paused")["btBackend"] == expected, i
            if expected == "native":
                before = call("getOption", key)
                assert call("changeOption", key, {"bt-enable-lpd": "true"}) == "OK"
                assert call("getOption", key)["bt-enable-lpd"] == "true"
                assert call("changeOption", key, {"bt-enable-lpd": "false"}) == "OK"
                assert call("getOption", key) == before
                assert call("changeOption", key, {"seed-time": "1"}) == "OK"
            call("remove", key)
        # Distinct info hashes let all the selection decisions be inspected before startup.
        for i, options in enumerate([{}, {"seed-time": "1"}, {"enable-peer-exchange": "true"},
                                     {"bt-tracker": job.url + "x"}, {"bt-seed-unverified": "true"},
                                     {}, {"select-file": "2"}, {}, {}, {"hash-check-only": "true"},
                                     {"select-file": "2", "seed-time": "1"},
                                     {"select-file": "1-2"}, {"bt-tracker": "udp://127.0.0.1:1/announce"},
                                     {"bt-tracker": "https://[::1]/announce"}, {"bt-exclude-tracker": "*"}]):
            multi = "select-file" in options
            raw, _ = torrent(f"test{i}", BODY if multi else job.data,
                             job.url if i != 5 else "https://[::1]/announce", multi=multi)
            links = [job.url] if i == 7 else []
            if i:
                options["bt-backend"] = "native"
            options["pause"] = "true"
            key = call("addTorrent", base64.b64encode(raw).decode(), links, options)
            selected = call("tellStatus", key, ["btBackend"])
            assert selected == {"btBackend": "native" if i in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13) else "libtorrent"}, (i, selected)
            if i in (6, 11):
                assert call("changeOption", key, {"seed-time": "1"}) == "OK"
                assert call("changeOption", key, {"bt-tracker-interval": "60"}) == "OK"
                before = call("getOption", key)
                assert float(before["seed-time"]) == 1
                assert before["bt-tracker-interval"] == "60"
                assert status(call, key, "paused")["btBackend"] == "native"
                assert call("changeOption", key, {"bt-tracker-interval": "0"}) == "OK"
            call("remove", key)
        udp = "udp://127.0.0.1:12345/announce"
        udp6 = "udp://[::1]:23456/announce"
        ws = "ws://127.0.0.1:1/announce"
        wss = "wss://[::1]:1/announce"
        for i, (url, extra, backend) in enumerate([
                (udp, {}, "native"), (udp6, {"bt-tracker": udp}, "native"),
                (udp, {"bt-tracker": job.url}, "native"),
                (udp, {"bt-tracker": "https://[::1]:443/announce"}, "native"),
                (udp, {"bt-tracker": ws}, "native"), (udp, {"bt-tracker": wss}, "native"),
                (job.url, {"bt-tracker": ws}, "native"), (job.url, {"bt-tracker": wss}, "native"),
                (ws, {"bt-tracker": udp}, "native"), (wss, {"bt-tracker": job.url}, "native"),
                (ws, {}, "libtorrent"), (wss, {}, "libtorrent"),
                (ws, {"bt-tracker": wss}, "libtorrent"),
                (udp, {"bt-tracker": ws, "bt-exclude-tracker": "*"}, "libtorrent"),
                (udp, {"bt-tracker": "ws://localhost:0"}, "libtorrent"),
                (udp, {"bt-tracker": "ftp://localhost/announce"}, "libtorrent"),
                (udp, {"bt-tracker": ws, "bt-backend": "libtorrent"}, "libtorrent"),
                (udp, {"bt-tracker": ws, "enable-peer-exchange": "true"}, "native"),
                (udp, {"bt-backend": "libtorrent"}, "libtorrent"),
                (udp, {"enable-peer-exchange": "true"}, "native"),
                (job.url, {"bt-tracker": udp, "bt-exclude-tracker": "*"}, "native")]):
            raw, _ = torrent(f"udp{i}", job.data, url)
            opts = {"pause": "true", "bt-backend": "native", **extra}
            gid = call("addTorrent", base64.b64encode(raw).decode(), [], opts)
            selected = status(call, gid, "paused")
            assert selected["btBackend"] == backend, (i, selected)
            skipped = [u for u in (url, extra.get("bt-tracker")) if u in (ws, wss)]
            bt = selected["bittorrent"]
            if backend == "native" and skipped:
                assert bt["skippedTrackers"] == skipped, bt
            else:
                assert "skippedTrackers" not in bt, bt
            call("remove", gid)
        assert not job.events
        print("default, seed policy, PEX, trackers, layout and web seed fallback passed", flush=True)


def checkpoint(folder):
    return row(folder, "SELECT gid,downloaded_bytes,payload_blob FROM tasks JOIN task_proto_ext "
               "USING(task_id) WHERE proto_ns='bt.cobalt' AND ext_version=1")


def multi_source(job, name="bundle", data=BODY):
    raw, digest = torrent(name, data, job.url, multi=True)
    job.prefix.with_suffix(".torrent").write_bytes(raw)
    job.digest = bytes.fromhex(digest)
    job.data, job.size = data, BLOCK
    job.count = (len(data) + BLOCK - 1) // BLOCK


def multi_resume(root):
    # The first 16 KiB piece straddles the 15,005-byte first file and the nested tail.
    folder = root / "multi-resume"
    with source(folder, "empty") as job:
        multi_source(job)
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)

        def check(call, state, done):
            current = wait(lambda: status(call, gid, state))
            assert current["btBackend"] == "native" and current["gid"] == gid, current
            assert int(current["completedLength"]) == done
            files = call("getFiles", gid)
            assert current["files"] == files
            assert [int(f["completedLength"]) for f in files] == [
                min(len(DATA), done), max(0, done - len(DATA))], files

        with engine(folder, *NATIVE) as (call, _):
            gid = job.add(call, pause="true")
            check(call, "paused", 0)
            seed.commands.put("block")
            call("unpause", gid)
            wait(lambda: len(seed.requests) > 1 and int(status(call, gid)["completedLength"]) == BLOCK)
            call("pause", gid)
            check(call, "paused", BLOCK)
            seed.commands.put("disconnect")
            saved = checkpoint(folder)
            assert saved[:2] == (gid, BLOCK) and int.from_bytes(saved[2], "big") == BLOCK
        verify(folder / "bundle/first.dat", DATA)
        tail = folder / "bundle/sub/tail.dat"
        verify(tail, TAIL[:BLOCK - len(DATA)])
        seed.requests.clear()
        count = len(job.events)
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            check(call, "paused", BLOCK)
            assert not seed.requests and len(job.events) == count
            call("unpause", gid)
            wait(lambda: seed.requests)
            assert seed.requests[0] == (1, 0), seed.requests
            call("pause", gid)
            check(call, "paused", BLOCK)
            seed.commands.put("disconnect")
        seed.requests.clear()

        count = len(job.events)
        # Corrupt just the part of piece zero which lives in the second file.
        stamp = tail.stat()
        with tail.open("r+b") as f:
            f.write(b"!")
        os.utime(tail, ns=(stamp.st_atime_ns, stamp.st_mtime_ns - 10_000_000_000))
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            check(call, "paused", 0)
            seed.commands.put("finish")
            call("unpause", gid)
            check(call, "complete", len(BODY))
            assert min(i for i, _ in seed.requests) == 0
            job.check_transfer(len(BODY), start=count)
        verify(folder / "bundle/first.dat", DATA)
        verify(tail, TAIL)
        assert not checkpoint(folder)
        print("native multi-file checkpoint and cross-file piece repair passed", flush=True)


def sparse(root):
    # The two complementary maps include a cross-file piece and a short last piece.
    for parity in (0, 1):
        folder = root / f"sparse-{parity}"
        with source(folder, "empty") as job:
            multi_source(job)
            seed = MeteredSeed(job, "127.0.0.1", "plain")
            job.seeds.append(seed)
            first = folder / "bundle/first.dat"
            tail = folder / "bundle/sub/tail.dat"
            tail.parent.mkdir(parents=True)
            data = bytearray(BODY)
            missing = set(range(1 - parity, job.count, 2))
            for i in missing:
                data[i * BLOCK] ^= 1
            first.write_bytes(data[:len(DATA)])
            tail.write_bytes(data[len(DATA):])
            left = sum(min(BLOCK, len(BODY) - i * BLOCK) for i in missing)
            done = len(BODY) - left
            head = len(DATA) if parity == 0 else 0

            def check(call, state):
                s = wait(lambda: status(call, gid, state))
                assert s["btBackend"] == "native" and int(s["completedLength"]) == done, s
                files = call("getFiles", gid)
                assert s["files"] == files
                assert [int(f["completedLength"]) for f in files] == [head, done - head], files

            with engine(folder, *NATIVE, "--check-integrity=true") as (call, _):
                gid = job.add(call)
                wait(lambda: seed.requests)
                check(call, "active")
                assert job.events[0] == ("started", 0, left), job.events
                assert seed.requests[0] == (min(missing), 0)
                call("pause", gid)
                check(call, "paused")
                seed.commands.put("disconnect")
                saved = checkpoint(folder)
                prefix = BLOCK if parity == 0 else 0
                assert saved[:2] == (gid, done) and int.from_bytes(saved[2], "big") == prefix
                bits = row(folder, "SELECT payload_blob FROM task_proto_ext "
                           "WHERE proto_ns='bt.cobalt.pieces' AND ext_version=1")
                assert bits == (bytes([0xaa if parity == 0 else 0x55]),), bits
            assert first.read_bytes() + tail.read_bytes() == data
            seed.requests.clear()
            count = len(job.events)
            # The initial integrity option is saved in the session. With a forced
            # recheck the paused snapshot must stay conservative until unpause.
            with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
                paused = wait(lambda: status(call, gid, "paused"))
                assert paused["completedLength"] == "0" and not seed.requests
                assert call("changeOption", gid, {"check-integrity": "false"}) == "OK"
            with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
                check(call, "paused")
                assert not seed.requests and len(job.events) == count
                seed.commands.put("finish")
                call("unpause", gid)
                final = wait(lambda: status(call, gid, "complete"))
                assert int(final["completedLength"]) == len(BODY)
                assert sorted(seed.requests) == [(i, 0) for i in sorted(missing)], seed.requests
                job.check_transfer(left, start=count)
            verify(first, DATA)
            verify(tail, TAIL)
            print("sparse", parity, "verified", done, "requests", seed.requests, flush=True)


def many_info(parts, size=BLOCK):
    # Integers denote virtual runs. Real files keep their original slot names.
    data = b"".join(bytes(part) for part in parts)
    files = []
    for i, part in enumerate(parts):
        name = str(i).encode()
        if isinstance(part, int):
            files.append({b"path": [b".pad", name], b"attr": b"p", b"length": part})
        else:
            files.append({b"path": [name], b"length": len(part)})
    return data, {b"name": b"many", b"piece length": size,
                  b"pieces": b"".join(hashlib.sha1(data[i:i+size]).digest()
                                      for i in range(0, len(data), size)), b"files": files}


def many_source(job, parts, size=BLOCK):
    job.data, info = many_info(parts, size)
    job.size = size
    job.count = (len(job.data) + size - 1) // size
    job.digest = hashlib.sha1(encode(info)).digest()
    path = job.prefix.with_suffix(".torrent")
    path.write_bytes(encode({b"announce": job.url.encode(), b"info": info}))
    return path, info


def padding(root):
    folder = root / "padding"
    with source(folder) as job, engine(folder, *NATIVE, "--allow-overwrite=true") as (call, _):
        # Of four blocks in piece 0, only block 1 contains real bytes. Piece 1
        # is all padding, and piece 2 ends with a short, entirely virtual block.
        parts = [BLOCK + 3, DATA, 2 * BLOCK - 3 - len(DATA), BLOCK, 4 * BLOCK,
                 b"tail", 2 * BLOCK + 3]
        many_source(job, parts, 4 * BLOCK)
        # A peer may return arbitrary bytes inside mixed-block padding.
        job.data = job.data[:BLOCK] + b"XYZ" + job.data[BLOCK + 3:]
        job.data = job.data[:8 * BLOCK + 4] + b"x" * (2 * BLOCK + 3)
        base = folder / "many"
        sentinel = base / ".pad/0"
        sentinel.parent.mkdir(parents=True)
        sentinel.write_bytes(b"keep")
        stamp = sentinel.stat().st_mtime_ns
        gid = job.add(call, **{"index-out": "2=chosen.bin"})
        final = wait(lambda: status(call, gid, "complete"))
        assert final["btBackend"] == "native", final
        assert final["completedLength"] == final["totalLength"] == str(len(DATA) + 4)
        assert [(f["index"], int(f["completedLength"])) for f in call("getFiles", gid)] == [
            ("1", len(DATA)), ("2", 4)]
        assert job.seeds[0].requests == [(0, BLOCK), (2, 0)], job.seeds[0].requests
        job.check_transfer(6 * BLOCK + 7, 2 * BLOCK)
        verify(base / "1", DATA)
        verify(folder / "chosen.bin", b"tail")
        verify(sentinel, b"keep")
        assert sentinel.stat().st_mtime_ns == stamp and list(sentinel.parent.iterdir()) == [sentinel]
    print("virtual blocks, mixed requests, protected pad path and visible indices", flush=True)


def padding_resume(root):
    folder = root / "padding-resume"
    with source(folder, "empty") as job:
        many_source(job, [BLOCK, DATA, BLOCK - len(DATA), b"skip", b"yy", BLOCK - 6, b"tail", 7])
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        done = len(DATA) + 2

        def check(call):
            paused = wait(lambda: status(call, gid, "paused"))
            assert paused["btBackend"] == "native" and int(paused["completedLength"]) == done
            assert int(paused["totalLength"]) == done + 4
            assert [int(f["completedLength"]) for f in call("getFiles", gid)] == [len(DATA), 0, 2, 0]
            assert row(folder, "SELECT downloaded_bytes,payload_blob FROM tasks JOIN task_proto_ext "
                       "USING(task_id) WHERE proto_ns='bt.cobalt.selection'") == (done, b"\xe0")

        with engine(folder, *NATIVE) as (call, _):
            gid = job.add(call, **{"select-file": "1,3-4", "index-out": "3=out.bin"})
            for _ in range(2):
                seed.commands.put("block")
            wait(lambda: len(seed.requests) >= 3 and int(status(call, gid)["completedLength"]) == done)
            call("pause", gid)
            check(call)
            assert call("changeOption", gid, {"seed-time": "1"}) == "OK"
            assert call("changeOption", gid, {"seed-time": "0"}) == "OK"
            seed.commands.put("disconnect")
        seed.requests.clear()
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            check(call)
            call("unpause", gid)
            wait(lambda: seed.requests)
            # Piece 1 can be reconstructed, piece 2 needs unselected real bytes.
            assert int(status(call, gid)["completedLength"]) == len(DATA)
            seed.commands.put("finish")
            final = wait(lambda: status(call, gid, "complete"))
            assert int(final["completedLength"]) == done + 4
            assert seed.requests == [(2, 0), (3, 0)], seed.requests
            assert job.events[-1] == ("stopped", BLOCK + 11, BLOCK), job.events
        verify(folder / "many/1", DATA)
        verify(folder / "out.bin", b"yy")
        verify(folder / "many/6", b"tail")
        assert {p.name for p in (folder / "many").iterdir()} == {"1", "6"}
    print("padded selection checkpoint, mixed recheck and unselected boundary retry", flush=True)


def bad_padding(root):
    folder = root / "bad-padding"
    with source(folder, "empty") as job:
        path, info = many_source(job, [b"A" * BLOCK, BLOCK, 7])
        # Only the short final padding hash is wrong.
        info[b"pieces"] = info[b"pieces"][:-20] + hashlib.sha1(bytes(BLOCK)).digest()
        job.digest = hashlib.sha1(encode(info)).digest()
        path.write_bytes(encode({b"announce": job.url.encode(), b"info": info}))
        args = [EXE, *FLAGS, *NATIVE, "--resume-db=state.db", f"--listen-port={free_port()}", "-T", path]
        result = subprocess.run(args, cwd=folder, capture_output=True, timeout=15)
        assert result.returncode and b"Invalid v1 padding piece" in result.stdout + result.stderr, result
        assert not job.events and not (folder / "many").exists()
    print("invalid pure padding digest rejected before discovery or output", flush=True)


def selected(root):
    # Multiple selected members share a piece with skipped bytes. A whole
    # unselected piece in the middle must never be requested.
    parts = [b"abc", b"", b"x" * (BLOCK - 5), b"de", b"z" * BLOCK, b"", b"tail"]
    folder = root / "selected"
    with source(folder) as job, engine(folder, *NATIVE, "--allow-overwrite=true") as (call, _):
        many_source(job, parts)
        base = folder / "many"
        base.mkdir()
        sentinel = base / "2"
        sentinel.write_bytes(b"unchanged")
        stamp = sentinel.stat().st_mtime_ns
        gid = job.add(call, **{"select-file": "1,4,6-7", "index-out": "7=chosen.bin"})
        final = wait(lambda: status(call, gid, "complete"))
        assert final["btBackend"] == "native" and final["seeder"] == "false", final
        assert final["totalLength"] == final["completedLength"] == "9", final
        files = call("getFiles", gid)
        assert [int(f["index"]) for f in files] == list(range(1, 8))
        assert [f["selected"] for f in files] == ["true", "false", "false", "true",
                                                 "false", "true", "true"]
        assert [int(f["completedLength"]) for f in files] == [3, 0, 0, 2, 0, 0, 4]
        assert job.seeds[0].requests == [(0, 0), (2, 0)], job.seeds[0].requests
        job.check_transfer(len(job.data), BLOCK + 4, 2 * BLOCK)
        assert {p.name for p in base.iterdir()} == {"0", "2", "3", "5"}
        verify(sentinel, b"unchanged")
        assert sentinel.stat().st_mtime_ns == stamp
        for i in (0, 3, 5):
            verify(base / str(i), parts[i])
        verify(folder / "chosen.bin", b"tail")
        assert not list(folder.glob("*.parts"))
    print("noncontiguous selection, shared boundary, skipped files and renamed tail", flush=True)


def selected_resume(root):
    folder = root / "selected-resume"
    with source(folder, "empty") as job:
        multi_source(job)
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        done = 2 * BLOCK - len(DATA)
        target = folder / "out.bin"

        def check(call):
            paused = wait(lambda: status(call, gid, "paused"))
            assert paused["btBackend"] == "native" and int(paused["completedLength"]) == done
            assert int(paused["totalLength"]) == len(TAIL)
            files = call("getFiles", gid)
            assert [int(f["completedLength"]) for f in files] == [0, done]
            assert Path(files[1]["path"]).name == target.name
            assert row(folder, "SELECT downloaded_bytes,payload_blob FROM tasks JOIN task_proto_ext "
                       "USING(task_id) WHERE proto_ns='bt.cobalt.selection'") == (done, b"\xc0")

        with engine(folder, *NATIVE) as (call, _):
            gid = job.add(call, **{"select-file": "2", "index-out": "2=out.bin"})
            for _ in range(2):
                seed.commands.put("block")
            wait(lambda: len(seed.requests) >= 3 and int(status(call, gid)["completedLength"]) == done)
            call("pause", gid)
            check(call)
            seed.commands.put("disconnect")
        verify(target, TAIL[:done])
        seed.requests.clear()
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            check(call)
            assert not seed.requests
            call("unpause", gid)
            wait(lambda: seed.requests)
            # Only piece 1 survives a fresh read, even though both were credited on pause.
            assert int(status(call, gid)["completedLength"]) == BLOCK
            seed.commands.put("finish")
            final = wait(lambda: status(call, gid, "complete"))
            assert final["btBackend"] == "native" and int(final["completedLength"]) == len(TAIL)
            assert sorted(seed.requests) == [(i, 0) for i in range(job.count) if i != 1]
            assert job.events[-1] == ("stopped", len(BODY) - BLOCK, BLOCK), job.events
        verify(target, TAIL)
        assert not (folder / "bundle").exists()
    print("selected progress on pause, cross-file re-fetch and reuse of complete pieces", flush=True)


def no_uploadable_data(root):
    # Unlimited seed time must not keep a task alive solely for virtual pieces.
    for padding in (False, True):
        folder = root / ("boundary-pad" if padding else "boundary")
        with source(folder) as job, engine(folder, "--bt-backend=native") as (call, _):
            parts = [b"abc", b"x" * (BLOCK - 3)]
            many_source(job, parts + ([BLOCK] if padding else []))
            gid = job.add(call, **{"select-file": "1"})
            final = wait(lambda: status(call, gid, "complete"), 8)
            assert final["btBackend"] == "native" and final["seeder"] == "false", final
            assert int(final["completedLength"]) == 3
            job.check_transfer(BLOCK, BLOCK, BLOCK)
            verify(folder / "many/0", b"abc")
            assert {p.name for p in (folder / "many").iterdir()} == {"0"}
    print("no sustained upload for discarded boundaries or virtual-only availability", flush=True)


def selected_first(root):
    folder = root / "selected-first"
    with source(folder) as job, engine(folder, *NATIVE) as (call, _):
        multi_source(job)
        target = folder / "chosen.bin"
        target.write_bytes(b"reserved")
        gid = job.add(call, **{"select-file": "1", "index-out": "1=chosen.bin"})
        final = wait(lambda: status(call, gid, "complete"))
        assert final["btBackend"] == "native" and final["completedLength"] == str(len(DATA))
        assert job.seeds[0].requests == [(0, 0)]
        job.check_transfer(len(BODY), BLOCK, len(BODY))
        renamed = "chosen." + job.digest.hex()[:10] + ".bin"
        assert Path(final["files"][0]["path"]).name == renamed
        verify(folder / renamed, DATA)
        verify(target, b"reserved")
        assert not (folder / "bundle").exists()
    print("only a boundary piece, collision suffix and no unselected output", flush=True)


def holes(root):
    folder = root / "holes"
    with source(folder) as job:
        parts = [b"", b"a" * (BLOCK + 3), b"b" * (BLOCK - 3), b"c" * (2 * BLOCK),
                 b"d" * (2 * BLOCK), b"tail", b""]
        many_source(job, parts)
        base = folder / "many"
        base.mkdir()
        for i in (2, 3, 4, 5):
            (base / str(i)).write_bytes(parts[i][:BLOCK] if i == 3 else parts[i])
        with engine(folder, *NATIVE, "--check-integrity=true") as (call, _):
            gid = job.add(call)
            final = wait(lambda: status(call, gid, "complete"))
            assert final["btBackend"] == "native"
            assert [int(f["completedLength"]) for f in final["files"]] == list(map(len, parts))
            assert sorted(job.seeds[0].requests) == [(0, 0), (1, 0), (3, 0)], job.seeds[0].requests
            assert job.events[0] == ("started", 0, 3 * BLOCK), job.events
        for i, part in enumerate(parts):
            verify(base / str(i), part)
        print("missing member, partial member, empty files and verified suffix", flush=True)


def multi_layout(root):
    folder = root / "multi-layout"
    with source(folder) as job:
        # Empty members, three non-empty files in a piece, exact boundary and short last piece.
        parts = [b"", b"abc", b"", b"de", b"f" * (BLOCK - 5), b"tail", b""]
        path, info = many_source(job, parts)
        args = [EXE, *FLAGS, *NATIVE, "--resume-db=state.db", f"--listen-port={free_port()}",
                "-T", path]
        result = subprocess.run(args, cwd=folder, capture_output=True, timeout=20)
        assert result.returncode == 0, result
        job.check_transfer(len(job.data))
        for i, part in enumerate(parts):
            verify(folder / "many" / str(i), part)
        job.events.clear()
        with engine(folder, *NATIVE, "--check-integrity=true") as (call, _):
            gid = job.add(call)
            final = wait(lambda: status(call, gid, "complete"))
            assert final["btBackend"] == "native" and not job.events
            assert [int(f["completedLength"]) for f in final["files"]] == list(map(len, parts))
            info[b"files"][1][b"attr"] = b"p"
            path.write_bytes(encode({b"announce": job.url.encode(), b"info": info}))
            pad = job.add(call, pause="true")
            assert status(call, pad, "paused")["btBackend"] == "native"
            call("remove", pad)
        print("native multi-file CLI, empty files, local recheck and pad admission passed", flush=True)


def multi_collision(root):
    folder = root / "multi-collision"
    folder.mkdir()
    with tracker(False) as (server, base), ExitStack() as stack:
        for index, data in enumerate((BODY, b"z" * len(BODY))):
            job = Download(folder, index, "empty", base, False)
            stack.callback(job.close)
            multi_source(job, data=data)
            server.jobs.append(job)
            job.seeds.append(MeteredSeed(job, "127.0.0.1", "plain"))
        first, second = server.jobs
        with engine(folder, *NATIVE, "-j2") as (call, _):
            one = first.add(call)
            wait(lambda: first.seeds[0].requests)
            two = second.add(call)
            wait(lambda: second.seeds[0].requests)
            assert one != two
            for job in server.jobs:
                job.seeds[0].commands.put("finish")
            for job, gid, name in ((first, one, "bundle"),
                                   (second, two, "bundle." + second.digest.hex()[:10])):
                final = wait(lambda: status(call, gid, "complete"))
                assert final["btBackend"] == "native"
                paths = [Path(f["path"]) for f in final["files"]]
                assert paths == [Path(name) / "first.dat", Path(name) / "sub/tail.dat"]
                verify(folder / paths[0], job.data[:len(DATA)])
                verify(folder / paths[1], job.data[len(DATA):])
        print("concurrent native multi-file tasks reserved distinct roots", flush=True)


def multi_reference(root):
    folder = root / "multi-reference"
    src = folder / "seed"
    (src / "bundle/sub").mkdir(parents=True)
    (src / "bundle/first.dat").write_bytes(DATA)
    (src / "bundle/sub/tail.dat").write_bytes(TAIL)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Tracker) as server:
        url = f"http://127.0.0.1:{server.server_port}/announce"
        raw, _ = torrent("bundle", BODY, url, multi=True)
        path = src / "test.torrent"
        path.write_bytes(raw)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with seeder(src, path, server), engine(folder, *NATIVE) as (call, _):
                gid = call("addTorrent", base64.b64encode(raw).decode(), [], {})
                final = wait(lambda: status(call, gid, "complete"))
                assert final["btBackend"] == "native" and final["bittorrent"]["mode"] == "multi"
                verify(folder / "bundle/first.dat", DATA)
                verify(folder / "bundle/sub/tail.dat", TAIL)
        finally:
            server.shutdown()
        print("aria2c to native multi-file transfer passed", flush=True)


def recovery(root):
    folder = root / "recovery"
    with source(folder) as job:
        target = folder / "source.bin"
        with engine(folder, *NATIVE) as (call, _):
            gid = job.add(call, **{"max-download-limit": "384K"})
            wait(lambda: int(call("tellStatus", gid)["completedLength"]) >= 2 * job.size)
            live = status(call, gid)
            assert live["btBackend"] == "native" and live["connections"] == "1", live
            assert len(call("getPeers", gid)) == 1
            call("pause", gid)
            paused = wait(lambda: status(call, gid, "paused"))
            saved = checkpoint(folder)
            assert saved[0] == gid and saved[1] == int(paused["completedLength"])
            assert saved[1] == int.from_bytes(saved[2], "big") < len(job.data)
            assert not row(folder, "SELECT 1 FROM task_proto_ext WHERE proto_ns='bt.resume'")
            assert call("getFiles", gid)[0]["completedLength"] == str(saved[1])
            assert job.events[-1][0] == "stopped"

        job.seeds[0].requests.clear()
        announces = len(job.events)

        def check_paused(call, expected):
            paused = wait(lambda: status(call, gid, "paused"))
            assert paused["btBackend"] == "native" and paused["gid"] == gid, paused
            assert int(paused["completedLength"]) == expected, paused
            assert int(paused["files"][0]["completedLength"]) == expected, paused
            assert int(call("getFiles", gid)[0]["completedLength"]) == expected
            assert len(job.events) == announces and not job.seeds[0].requests

        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            check_paused(call, saved[1])
        stamp = target.stat()
        with target.open("r+b") as partial:
            partial.seek(job.size + 37)
            partial.write(b"changed")
        # Make the change visible even on filesystems with coarse timestamps.
        os.utime(target, ns=(stamp.st_atime_ns, stamp.st_mtime_ns - 10_000_000_000))
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _), notifications(call.port) as events:
            check_paused(call, 0)
            call("unpause", gid)
            end = wait(lambda: status(call, gid, "complete"))
            assert end["completedLength"] == str(len(job.data)) and end["btBackend"] == "native"
            seen = events(gid)
            assert seen.count("aria2.onBtDownloadComplete") == 1 and seen[-2:] == [
                "aria2.onBtDownloadComplete", "aria2.onDownloadComplete"], seen
            missing = {1} | set(range(saved[1] // job.size, job.count))
            assert {i for i, _ in job.seeds[0].requests} == missing, job.seeds[0].requests
            job.check_transfer(len(job.data) - saved[1] + job.size, start=announces)
        verify(target, job.data)
        assert not checkpoint(folder)
        print("same GID across restart, changed second piece, notifications and cleanup passed", flush=True)


def cancel(root):
    folder = root / "cancel"
    with source(folder) as job:
        existing = folder / "source.bin"
        existing.write_bytes(b"keep")
        with engine(folder, *NATIVE, "--max-bt-download-limit=1") as (call, _):
            gid = job.add(call)
            wait(lambda: job.seeds[0].requests)
            assert Path(call("getFiles", gid)[0]["path"]).name != existing.name
            start = time.monotonic()
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 3)
            call("unpause", gid)
            wait(lambda: len([e for e in job.events if e[0] == "started"]) == 2, 3)
            call("remove", gid)
            wait(lambda: status(call, gid, "removed"), 3)
            assert call("getPeers", gid) == []
            assert time.monotonic() - start < 6 and not any(e[0] == "completed" for e in job.events)
        assert not checkpoint(folder) and existing.read_bytes() == b"keep"
        print("collision suffix, pause and removal while waiting for credit passed", flush=True)


def restart(root):
    folder = root / "restart"
    with source(folder) as job:
        with engine(folder, *NATIVE, "--max-bt-download-limit=256K") as (call, proc):
            gid = job.add(call)
            wait(lambda: (saved := checkpoint(folder)) and saved[1] >= job.size)
            call("saveSession")
            proc.kill()
            proc.wait(8)
        job.seeds[0].requests.clear()
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            assert wait(lambda: status(call, gid, "complete"))["btBackend"] == "native"
            assert min(i for i, _ in job.seeds[0].requests) >= 1
        verify(folder / "source.bin", job.data)
        print("active checkpoint after forced process exit passed", flush=True)


def ownership(root):
    folder = root / "ownership"
    with source(folder) as job:
        ws = "ws://127.0.0.1:1/unused"
        announce_list(job, [[ws], [job.url]])
        with engine(folder, *NATIVE, "--max-bt-download-limit=1") as (call, _):
            gid = job.add(call)
            wait(lambda: job.seeds[0].requests)
            call("pause", gid)
            paused = wait(lambda: status(call, gid, "paused"))
            assert paused["bittorrent"]["skippedTrackers"] == [ws], paused
        # A legacy namespace wins even when its payload cannot be decoded.
        row(folder, "INSERT INTO task_proto_ext SELECT task_id,'bt.resume',1,X'00','' "
                    "FROM tasks WHERE gid=?", gid)
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            paused = wait(lambda: status(call, gid, "paused"))
            assert paused["btBackend"] == "libtorrent", paused
            assert "skippedTrackers" not in paused["bittorrent"], paused
            assert paused["bittorrent"]["announceList"] == [[ws], [job.url]]
            call("remove", gid)
        print("legacy checkpoint ownership passed", flush=True)


def unlimit(root):
    folder = root / "unlimit"
    with source(folder) as job, engine(folder, *NATIVE, "--max-overall-download-limit=1") as (call, _):
        gid = job.add(call)
        wait(lambda: job.seeds[0].requests)
        assert len(job.seeds[0].requests) == 1
        call("changeGlobalOption", {"max-overall-download-limit": "0"})
        wait(lambda: status(call, gid, "complete"), 4)
        verify(folder / "source.bin", job.data)
        print("dynamic global limit release passed", flush=True)


def limits(root):
    for key in ("max-bt-download-limit", "max-overall-download-limit", "max-download-limit"):
        folder = root / key
        with source(folder) as job, engine(folder, *NATIVE, f"--{key}=384K") as (call, _):
            start = time.monotonic()
            gid = job.add(call)
            completed = wait(lambda: status(call, gid, "complete"), 15)
            elapsed = time.monotonic() - start
            assert completed["downloadSpeed"] == "0", completed
            assert 2.2 < elapsed < 12, (key, elapsed)
            verify(folder / "source.bin", job.data)
            print(key, round(elapsed, 3), "s", flush=True)


def local_check(root):
    folder = root / "local"
    with source(folder) as job:
        target = folder / "source.bin"
        target.write_bytes(job.data)
        with engine(folder, *NATIVE, "--check-integrity=true") as (call, _):
            gid = job.add(call)
            final = wait(lambda: status(call, gid, "complete"))
            assert final["btBackend"] == "native" and final["completedLength"] == str(len(job.data))
            assert not job.events and not job.seeds[0].requests
        verify(target, job.data)
        print("fully verified existing output completed without a tracker request", flush=True)


def same_process(root):
    folder = root / "same"
    with source(folder) as job, engine(folder, *NATIVE, "--max-bt-download-limit=384K") as (call, _):
        gid = job.add(call)
        wait(lambda: int(call("tellStatus", gid)["completedLength"]) >= job.size)
        call("pause", gid)
        paused = wait(lambda: status(call, gid, "paused"))
        saved = int(paused["completedLength"])
        assert call("changeOption", gid, {"enable-peer-exchange": "true"}) == "OK"
        assert call("getOption", gid)["enable-peer-exchange"] == "true"
        assert call("changeOption", gid, {"seed-time": "1"}) == "OK"
        assert call("changeOption", gid, {"seed-time": "0"}) == "OK"
        job.seeds[0].requests.clear()
        call("unpause", gid)
        wait(lambda: status(call, gid, "complete"))
        assert min(i for i, _ in job.seeds[0].requests) * job.size == saved
        verify(folder / "source.bin", job.data)
        print("same-process pause and resume at byte", saved, flush=True)


def queued_resume(root):
    folder = root / "queued-resume"
    folder.mkdir()

    def checkpoint_for(gid):
        return row(folder, "SELECT state,downloaded_bytes,payload_blob,mtime_ns FROM tasks "
                   "JOIN task_proto_ext USING(task_id) JOIN task_files USING(task_id) "
                   "WHERE gid=? AND proto_ns='bt.cobalt' AND ext_version=1", gid)

    with tracker(False) as (server, base), ExitStack() as stack:
        for index in range(5):
            job = Download(folder, index, "plain", base, False)
            server.jobs.append(job)
            stack.callback(job.close)
        job, *others = server.jobs
        with engine(folder, *NATIVE, "-j5") as (call, _):
            gid = job.add(call, **{"max-download-limit": "384K"})
            wait(lambda: int(call("tellStatus", gid)["completedLength"]) >= 2 * job.size)
            call("pause", gid)
            saved_bytes = int(wait(lambda: status(call, gid, "paused"))["completedLength"])
            saved = checkpoint_for(gid)
            assert saved_bytes == saved[1] == int.from_bytes(saved[2], "big") < len(job.data)
            job.seeds[0].requests.clear()
            announces = len(job.events)

            # Occupy all four native slots while the engine admits a fifth task.
            blockers = [other.add(call, **{"max-download-limit": "1"}) for other in others]
            wait(lambda: all(other.seeds[0].requests for other in others))
            call("unpause", gid)
            wait(lambda: status(call, gid))

            # Observe two actual autosaves on a running sibling, regardless of
            # where its first save falls relative to the queued resume.
            def saved_at():
                return row(folder, "SELECT updated_at FROM tasks WHERE gid=?", blockers[0])[0]

            for _ in range(2):
                previous = saved_at()
                wait(lambda: saved_at() > previous)
            assert checkpoint_for(gid) == saved
            assert int(status(call, gid)["completedLength"]) == saved_bytes
            call("pause", gid)
            paused = wait(lambda: status(call, gid, "paused"))
            assert int(paused["completedLength"]) == saved_bytes
            assert int(call("getFiles", gid)[0]["completedLength"]) == saved_bytes
            assert checkpoint_for(gid) == saved
            assert len(job.events) == announces and not job.seeds[0].requests
            for key in blockers:
                call("remove", key)
            wait(lambda: not call("tellActive"))

        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            paused = wait(lambda: status(call, gid, "paused"))
            assert paused["btBackend"] == "native" and int(paused["completedLength"]) == saved_bytes
            call("unpause", gid)
            wait(lambda: status(call, gid, "complete"))
            assert min(i for i, _ in job.seeds[0].requests) * job.size == saved_bytes
            verify(folder / "source.bin", job.data)
            print("queued resume preserved prefix across autosave, pause and restart", saved_bytes, flush=True)


def direct(root):
    folder = root / "direct"
    with source(folder) as job, http.server.ThreadingHTTPServer(("127.0.0.1", 0), resume.Origin) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with engine(folder, *NATIVE, "--max-overall-download-limit=512K") as (call, _):
                other = call("addUri", [f"http://127.0.0.1:{server.server_port}/bulk"], {"split": "1"})
                wait(lambda: int(call("tellStatus", other)["completedLength"]) >= 524288)
                before = int(call("tellStatus", other)["completedLength"])
                start = time.monotonic()
                gid = job.add(call)
                wait(lambda: status(call, gid, "complete"), 14)
                elapsed = time.monotonic() - start
                gained = int(status(call, other)["completedLength"]) - before
                combined = (len(job.data) + gained) / elapsed / 1024
                print("HTTP + native KiB/s", round(combined, 1), "HTTP bytes", gained, flush=True)
                assert 3.2 < elapsed < 12 and 370 < combined < 635 and gained > 524288
                call("changeGlobalOption", {"max-overall-download-limit": "0"})
                wait(lambda: status(call, other, "complete"), 12)
                verify(folder / "source.bin", job.data)
                verify(folder / "bulk", resume.HTTP_DATA)
        finally:
            server.shutdown()


def slope(samples, column):
    mean = sum(s[0] for s in samples) / len(samples)
    variance = sum((s[0] - mean) ** 2 for s in samples)
    return sum((s[0] - mean) * s[column] for s in samples) / variance


def check_reclaimed(call, other, finished, before):
    # Keep the old 3.5 s reading for comparison. A poll can fall just before
    # a batched libtorrent update, so only end the measurement on a change.
    updates = []
    previous = before
    short = None
    elapsed = time.monotonic() - finished
    while elapsed < 9:
        boundary = 3.5 if short is None else 9
        time.sleep(max(0, min(.25, boundary - elapsed)))
        legacy = status(call, other)
        elapsed = time.monotonic() - finished
        assert legacy and legacy["btBackend"] == "libtorrent", legacy
        size = int(legacy["completedLength"])
        assert size >= previous, (before, updates, size)
        if short is None and elapsed >= 3.5:
            short = (size - before) / elapsed / 1024
        if size == previous:
            continue
        updates.append((elapsed, size))
        previous = size
        if len(updates) >= 4 and 5 <= elapsed <= 9 and elapsed - updates[0][0] >= 4:
            break
    else:
        raise AssertionError(("Insufficient recovery updates", before, updates))

    # Include any initial stall in the overall rate, and exclude the possibly
    # stale baseline from the slope. Never extend a slow window to get a pass.
    overall = (size - before) / elapsed / 1024
    steady = slope(updates, 1) / 1024
    print("recovery baseline and updates (s, bytes)", before, updates, flush=True)
    print("libtorrent after native finished KiB/s (3.5s, overall, slope)",
          round(short, 2), round(overall, 2), round(steady, 2), flush=True)
    assert min(overall, steady) > 245, (overall, steady, updates)


def mixed(root):
    folder = root / "mixed"
    with source(folder) as job, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Tracker) as server:
        src = folder / "seed"
        src.mkdir()
        # Sample several libtorrent update periods. The two clients expose progress
        # at different granularities, so a single status pair is a noisy estimate.
        job.data *= 3
        job.count = (len(job.data) + job.size - 1) // job.size
        job.digest = metadata(folder, job.data, job.size, job.url)
        (folder / "test.torrent").replace(job.prefix.with_suffix(".torrent"))
        # Leave enough data for the recovery window and the final unlimit check.
        data = job.data * 3
        (src / "other.bin").write_bytes(data)
        raw, _ = torrent("other.bin", data, f"http://127.0.0.1:{server.server_port}/announce")
        path = src / "other.torrent"
        path.write_bytes(raw)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with seeder(src, path, server), engine(folder, *NATIVE, "--max-overall-download-limit=512K",
                                                   "--max-bt-download-limit=384K") as (call, _):
                other = call("addTorrent", base64.b64encode(raw).decode(), [], {"bt-backend": "libtorrent"})
                wait(lambda: int(call("tellStatus", other)["completedLength"]) >= 786432)
                start = time.monotonic()
                gid = job.add(call)
                samples = []
                while time.monotonic() - start < 35:
                    active = call("tellStatus", gid)
                    legacy = status(call, other)
                    assert legacy and legacy["btBackend"] == "libtorrent", legacy
                    assert active["btBackend"] == "native" and active["status"] != "error", active
                    observed = time.monotonic()
                    now = observed - start
                    if active["status"] == "complete":
                        break
                    if now >= 2:
                        # Count actual native request bytes until the short final block.
                        samples.append((now, int(legacy["completedLength"]),
                                        min(len(job.data), len(job.seeds[0].requests) * BLOCK)))
                    time.sleep(.25)
                else:
                    raise AssertionError(samples)
                # Do not count repeated reads of a stale libtorrent snapshot as
                # independent measurements. Use the same timestamps for both sides.
                updates = [s for prev, s in zip(samples, samples[1:]) if prev[1] != s[1]]
                print("overlap samples (s, libtorrent bytes, requested native bytes)",
                      [(round(t, 3), a, b) for t, a, b in samples], flush=True)
                assert len(updates) >= 5 and updates[-1][0] - updates[0][0] >= 8, samples
                rates = [slope(updates, i) / 1024 for i in (1, 2)]
                print("libtorrent + native KiB/s", *(round(x, 2) for x in rates),
                      "total", round(sum(rates), 2), "over", len(updates), "updates", flush=True)
                assert min(rates) > 140 and 320 < sum(rates) < 430, samples
                assert 14 < now < 30
                check_reclaimed(call, other, observed, int(legacy["completedLength"]))
                call("changeGlobalOption", {"max-overall-download-limit": "0", "max-bt-download-limit": "0"})
                wait(lambda: status(call, other, "complete"), 12)
                verify(folder / "source.bin", job.data)
                verify(folder / "other.bin", data)
        finally:
            server.shutdown()


def m661_options(root):
    # 1. hash-check-only on missing and complete files: zero tracker traffic, no created files.
    missing_dir = root / "m661-check-missing"
    with source(missing_dir) as job, engine(missing_dir, *NATIVE) as (call, _):
        gid = job.add(call, **{"hash-check-only": "true"})
        done = wait(lambda: status(call, gid, "complete"), 10)
        assert done["btBackend"] == "native", done
        assert done["completedLength"] == "0" and done["seeder"] == "false", done
        assert not (missing_dir / "source.bin").exists()
        assert job.events == [], job.events
    done_dir = root / "m661-check-done"
    with source(done_dir) as job, engine(done_dir, *NATIVE) as (call, _):
        (done_dir / "source.bin").write_bytes(job.data)
        gid = job.add(call, **{"hash-check-only": "true"})
        done = wait(lambda: status(call, gid, "complete"), 10)
        assert done["btBackend"] == "native", done
        assert done["completedLength"] == str(len(job.data)) and done["seeder"] == "false", done
        assert job.events == [], job.events

    # 2. multi-segment listen-port skips occupied first segment and binds in the second.
    port_dir = root / "m661-ports"
    with socket.socket() as busy:
        busy.bind(("0.0.0.0", 0))
        busy.listen(1)
        first = busy.getsockname()[1]
        second = free_port()
        with source(port_dir) as job:
            with engine(port_dir, *NATIVE, f"--listen-port={first},{second}-{second}",
                        "--seed-time=10", "--seed-ratio=0") as (call, _):
                gid = job.add(call)
                wait(lambda: call("tellStatus", gid, ["seeder"])["seeder"] == "true", 15)
                with socket.create_connection(("127.0.0.1", second), timeout=3):
                    pass
                verify(port_dir / "source.bin", job.data)
                call("remove", gid)
                wait(lambda: status(call, gid, "removed"), 8)

    # 3. bt-tracker-interval=1 overrides the tracker's 120s interval.
    class SlowIntervalDownload(Download):
        def announce(self, values, server):
            reply = super().announce(values, server)
            reply[b"interval"] = 120
            return reply

    int_dir = root / "m661-interval"
    int_dir.mkdir()
    with tracker(False) as (server, base):
        job = SlowIntervalDownload(int_dir, 0, "empty", base, False)
        server.jobs.append(job)
        try:
            seed = MeteredSeed(job, "127.0.0.1", "even")
            job.seeds.append(seed)
            with engine(int_dir, *NATIVE) as (call, _):
                gid = job.add(call, **{"bt-tracker-interval": "1"})
                wait(lambda: len([e for e in job.events if e[0] == "update"]) >= 1, 8)
                call("remove", gid)
                wait(lambda: status(call, gid, "removed"), 8)
        finally:
            job.close()

    # 4. bt-prioritize-piece=head=16K,tail=16K requests piece 0 and last piece before middle.
    prio_dir = root / "m661-priority"
    with source(prio_dir) as job, engine(prio_dir, *NATIVE) as (call, _):
        gid = job.add(call, **{"bt-prioritize-piece": "head=16K,tail=16K"})
        wait(lambda: status(call, gid, "complete"), 15)
        verify(prio_dir / "source.bin", job.data)
        order = []
        for idx, _ in job.seeds[0].requests:
            if idx not in order:
                order.append(idx)
        last_piece = job.count - 1
        tail_first = (len(job.data) - 16384) // job.size
        expected = [0, *range(tail_first, last_piece + 1)]
        assert last_piece >= 2 and expected == [0, last_piece - 1, last_piece], (order, expected)
        assert order[:len(expected)] == expected, order
    print("m661 hash-check-only, multi-port, tracker-interval and prioritize-piece passed", flush=True)


def m662_peer_concurrency(root):
    for label, limit in (("eight", 8), ("capped-six", 6)):
        folder = root / f"m662-{label}"
        with source(folder, "empty") as job:
            seeds = [MeteredSeed(job, "127.0.0.1", "plain") for _ in range(8)]
            job.seeds.extend(seeds)
            with engine(folder, *NATIVE, f"--bt-max-peers={limit}") as (call, _):
                gid = job.add(call)
                wait(lambda: len(call("getPeers", gid)) == limit, 12)
                if limit == 6:
                    time.sleep(0.4)
                peers = call("getPeers", gid)
                assert len(peers) == limit, peers
                assert len({int(p["port"]) for p in peers}) == limit, peers
                for s in seeds:
                    s.commands.put("finish")
                done = wait(lambda: status(call, gid, "complete"), 15)
                assert done["btBackend"] == "native", done
                assert call("getPeers", gid) == []
                verify(folder / "source.bin", job.data)
    print("m662 peer concurrency (8 active, 6 capped) passed", flush=True)


def _relay(a, b):
    def pump(src, dst):
        try:
            while chunk := src.recv(65536):
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
    t = threading.Thread(target=pump, args=(a, b), daemon=True)
    t.start()
    pump(b, a)
    t.join(2)


@contextmanager
def http_forward_proxy():
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append((self.path, self.headers.get("Proxy-Authorization")))
            from urllib.parse import urlsplit
            parts = urlsplit(self.path)
            host, port = parts.hostname, parts.port or 80
            target = parts.path + (f"?{parts.query}" if parts.query else "")
            with socket.create_connection((host, port), timeout=5) as upstream:
                upstream.sendall(f"GET {target} HTTP/1.1\r\nHost: {parts.netloc}\r\nConnection: close\r\n\r\n".encode())
                raw = b""
                while chunk := upstream.recv(65536):
                    raw += chunk
            self.connection.sendall(raw)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        try:
            yield server.server_port, seen
        finally:
            server.shutdown()
            thread.join(2)


@contextmanager
def socks5_proxy(expected_user, expected_pass):
    tcp_targets, udp_packets = [], []
    stop = threading.Event()
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    srv.settimeout(.05)

    def recv_exact(sock, n):
        buf = b""
        while len(buf) < n:
            part = sock.recv(n - len(buf))
            if not part:
                raise EOFError
            buf += part
        return buf

    def handle(conn):
        with conn:
            conn.settimeout(5)
            ver, nmethods = recv_exact(conn, 2)
            assert ver == 5
            methods = recv_exact(conn, nmethods)
            assert 2 in methods
            conn.sendall(b"\x05\x02")
            aver, ulen = recv_exact(conn, 2)
            user = recv_exact(conn, ulen).decode()
            plen = recv_exact(conn, 1)[0]
            passwd = recv_exact(conn, plen).decode()
            ok = aver == 1 and user == expected_user and passwd == expected_pass
            conn.sendall(b"\x01" + (b"\x00" if ok else b"\x01"))
            if not ok:
                return
            ver, cmd, _, atyp = recv_exact(conn, 4)
            assert ver == 5
            if atyp == 1:
                host = socket.inet_ntop(socket.AF_INET, recv_exact(conn, 4))
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, recv_exact(conn, 16))
            else:
                host = recv_exact(conn, recv_exact(conn, 1)[0]).decode()
            port = int.from_bytes(recv_exact(conn, 2), "big")
            if cmd == 1:
                tcp_targets.append((host, port))
                with socket.create_connection((host, port), timeout=5) as upstream:
                    conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                    _relay(conn, upstream)
            elif cmd == 3:
                relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                relay.bind(("127.0.0.1", 0))
                relay.settimeout(.1)
                rport = relay.getsockname()[1]
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + rport.to_bytes(2, "big"))
                client_ep = None
                with relay:
                    while not stop.is_set():
                        try:
                            data, src = relay.recvfrom(65536)
                        except TimeoutError:
                            continue
                        if client_ep is None:
                            client_ep = src
                        if src == client_ep:
                            assert data[:3] == b"\x00\x00\x00"
                            at = data[3]
                            off = 4
                            if at == 1:
                                dst_host = socket.inet_ntop(socket.AF_INET, data[off:off + 4])
                                off += 4
                            elif at == 4:
                                dst_host = socket.inet_ntop(socket.AF_INET6, data[off:off + 16])
                                off += 16
                            else:
                                ln = data[off]
                                dst_host = data[off + 1:off + 1 + ln].decode()
                                off += 1 + ln
                            dst_port = int.from_bytes(data[off:off + 2], "big")
                            payload = data[off + 2:]
                            udp_packets.append((dst_host, dst_port, payload))
                            relay.sendto(payload, (dst_host, dst_port))
                        else:
                            hdr = b"\x00\x00\x00\x01" + socket.inet_aton(src[0]) + src[1].to_bytes(2, "big")
                            relay.sendto(hdr + data, client_ep)

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield srv.getsockname()[1], tcp_targets, udp_packets
    finally:
        stop.set()
        srv.close()
        thread.join(2)


def m663_network_and_proxy(root):
    import struct
    # 1. disable-ipv6 + bt-external-ip + interface + multiple-interface.
    d1 = root / "m663-v4only"
    with source(d1, "empty", False) as job:
        v4 = Seed(job, "127.0.0.1", "plain")
        v6 = Seed(job, "::1", "plain")
        job.seeds.extend([v4, v6])
        seen_ips = []
        orig_announce = job.announce
        def capture(values, server):
            seen_ips.append(values.get("ip", [None])[0])
            return orig_announce(values, server)
        job.announce = capture
        with engine(d1, *NATIVE, "--disable-ipv6=true", "--bt-external-ip=203.0.113.7",
                    "--interface=127.0.0.1") as (call, _):
            gid = job.add(call)
            done = wait(lambda: status(call, gid, "complete"), 15)
            assert done["btBackend"] == "native", done
            assert seen_ips and all(ip == "203.0.113.7" for ip in seen_ips), seen_ips
            assert v4.connections >= 1 and v6.connections == 0, (v4.connections, v6.connections)
            verify(d1 / "source.bin", job.data)

    d1b = root / "m663-multi-if"
    with source(d1b) as job, engine(d1b, *NATIVE, "--multiple-interface=127.0.0.1,127.0.0.1") as (call, _):
        gid = job.add(call)
        done = wait(lambda: status(call, gid, "complete"), 15)
        assert done["btBackend"] == "native", done
        verify(d1b / "source.bin", job.data)

    # 2. http-proxy with Basic auth.
    d2 = root / "m663-http-proxy"
    with source(d2) as job, http_forward_proxy() as (pport, seen):
        with engine(d2, *NATIVE, "--no-proxy=", f"--http-proxy=http://127.0.0.1:{pport}",
                    "--http-proxy-user=alice", "--http-proxy-passwd=secret") as (call, _):
            gid = job.add(call)
            done = wait(lambda: status(call, gid, "complete"), 15)
            assert done["btBackend"] == "native", done
            expected_auth = "Basic " + base64.b64encode(b"alice:secret").decode()
            assert seen and all(p.startswith("http://") and a == expected_auth for p, a in seen), seen
            verify(d2 / "source.bin", job.data)

    # 3. all-proxy (SOCKS5 TCP for both HTTP tracker and peer connections).
    d3 = root / "m663-socks5-tcp"
    with source(d3) as job, socks5_proxy("bob", "pw") as (sport, tcp_targets, _):
        with engine(d3, *NATIVE, "--no-proxy=", f"--all-proxy=socks5://bob:pw@127.0.0.1:{sport}") as (call, _):
            gid = job.add(call)
            done = wait(lambda: status(call, gid, "complete"), 15)
            assert done["btBackend"] == "native", done
            peer_port = job.seeds[0].port
            assert any(p == peer_port for _, p in tcp_targets), tcp_targets
            assert len(tcp_targets) >= 2, tcp_targets
            verify(d3 / "source.bin", job.data)

    # 4. bt-udp-socks-proxy (SOCKS5 UDP ASSOCIATE + BEP 15 external IP).
    d4 = root / "m663-socks5-udp"
    d4.mkdir()
    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    udp_srv.settimeout(.1)
    uport = udp_srv.getsockname()[1]
    stop_udp = threading.Event()
    udp_url = f"udp://127.0.0.1:{uport}/announce"
    with tracker(False) as (server, _):
        job = Download(d4, 0, "plain", f"http://127.0.0.1:{server.server_port}", False)
        server.jobs.append(job)
        announce_list(job, [[udp_url]])
        def udp_tracker_loop():
            conn_id = 0x1122334455667788
            while not stop_udp.is_set():
                try:
                    data, addr = udp_srv.recvfrom(65536)
                except TimeoutError:
                    continue
                except OSError:
                    break
                if len(data) < 16:
                    continue
                action, tx = struct.unpack("!II", data[8:16])
                if action == 0:
                    udp_srv.sendto(struct.pack("!IIQ", 0, tx, conn_id), addr)
                elif action == 1:
                    if len(data) >= 56:
                        job.peer_id = data[36:56]
                    peers = b"".join(s.address for s in job.seeds if s.family == socket.AF_INET)
                    udp_srv.sendto(struct.pack("!IIIII", 1, tx, 120, 0, len(job.seeds)) + peers, addr)
        ut = threading.Thread(target=udp_tracker_loop, daemon=True)
        ut.start()
        try:
            with socks5_proxy("carol", "pw3") as (sport, _, udp_packets):
                with engine(d4, *NATIVE, "--no-proxy=", f"--bt-udp-socks-proxy=socks5://carol:pw3@127.0.0.1:{sport}",
                            "--bt-external-ip=203.0.113.7") as (call, _):
                    gid = job.add(call)
                    done = wait(lambda: status(call, gid, "complete"), 15)
                    assert done["btBackend"] == "native", done
                    announces = [pkt for h, p, pkt in udp_packets if p == uport and len(pkt) >= 98 and struct.unpack("!I", pkt[8:12])[0] == 1]
                    assert announces, udp_packets
                    assert announces[0][84:88] == socket.inet_aton("203.0.113.7"), announces[0][84:88]
                    verify(d4 / "source.bin", job.data)
        finally:
            stop_udp.set()
            udp_srv.close()
            ut.join(2)
            job.close()
    print("m663 disable-ipv6, external-ip, interface, http-proxy, socks5 TCP and UDP passed", flush=True)


def m664_crypto_encryption(root):
    from BtContinueTest import tracker as interop_tracker
    # Full RC4 MSE/PE encryption: native<->native (+ reject plaintext), native<->libtorrent.
    for label, seed_be, down_be in (
        ("native-native", "native", "native"),
        ("native-libtorrent", "native", "libtorrent"),
        ("libtorrent-native", "libtorrent", "native"),
    ):
        folder = root / f"m664-{label}"
        src_dir, dst_dir = folder / "src", folder / "dst"
        src_dir.mkdir(parents=True)
        dst_dir.mkdir(parents=True)
        sport = free_port()
        with interop_tracker() as (server, url):
            server.seed_port = sport
            raw, info_hex = torrent("source.bin", BODY, url)
            digest = bytes.fromhex(info_hex)
            (src_dir / "source.bin").write_bytes(BODY)
            enc_flags = ["--bt-force-encryption=true", "--bt-require-crypto=true",
                         "--bt-min-crypto-level=arc4"]
            with engine(src_dir, f"--bt-backend={seed_be}", "--check-integrity=true",
                        "--seed-time=15", "--seed-ratio=0", *enc_flags,
                        listen=sport) as (seed_call, _):
                sgid = seed_call("addTorrent", base64.b64encode(raw).decode(), [], {})
                wait(lambda: resume.seeding(seed_call, sgid), 15)
                assert status(seed_call, sgid)["btBackend"] == seed_be
                if label == "native-native":
                    # Plaintext legacy BitTorrent handshake must be rejected.
                    with socket.create_connection(("127.0.0.1", sport), timeout=3) as raw_sock:
                        raw_sock.settimeout(3)
                        raw_sock.sendall(b"\x13BitTorrent protocol" + bytes(8) + digest + b"P" * 20)
                        assert raw_sock.recv(68) == b""
                with engine(dst_dir, f"--bt-backend={down_be}", "--seed-time=0",
                            *enc_flags) as (down_call, _):
                    dgid = down_call("addTorrent", base64.b64encode(raw).decode(), [], {})
                    done = wait(lambda: status(down_call, dgid, "complete"), 15)
                    assert done["btBackend"] == down_be, done
                    verify(dst_dir / "source.bin", BODY)
                print("m664 passed", label, flush=True)
                seed_call("remove", sgid)
                wait(lambda: status(seed_call, sgid, "removed"), 8)
    print("m664 MSE/PE RC4 encryption (native<->native, plaintext reject, libtorrent interop) passed", flush=True)


def m681_xpe_and_seed_unverified(root):
    # Verify native x.pe= magnet (no tracker/DHT/LPD) + native --bt-seed-unverified=true.
    folder = root / "m681"
    folder.mkdir()
    seed_dir = folder / "seed"
    dst_dir = folder / "dst"
    seed_dir.mkdir()
    dst_dir.mkdir()
    with source(folder / "src") as job:
        (seed_dir / "source.bin").write_bytes(job.data)
        raw = job.prefix.with_suffix(".torrent").read_bytes()
        digest_hex = job.digest.hex()
        sport = free_port()
        with engine(seed_dir, "--bt-backend=native", "--bt-seed-unverified=true",
                    "--enable-dht=false", "--enable-dht6=false", "--bt-enable-lpd=false",
                    listen=sport) as (seed_call, _):
            sgid = seed_call("addTorrent", base64.b64encode(raw).decode(), [], {})
            wait(lambda: resume.seeding(seed_call, sgid), 15)
            assert status(seed_call, sgid)["btBackend"] == "native"
            magnet = f"magnet:?xt=urn:btih:{digest_hex}&x.pe=127.0.0.1:{sport}"
            with engine(dst_dir, "--bt-backend=native", "--seed-time=0",
                        "--enable-dht=false", "--enable-dht6=false",
                        "--bt-enable-lpd=false") as (down_call, _):
                parent = down_call("addUri", [magnet], {})
                pstate = wait(lambda: status(down_call, parent, "complete"), 15)
                assert pstate["btBackend"] == "native", pstate
                assert len(pstate.get("followedBy", [])) == 1, pstate
                child = pstate["followedBy"][0]
                done = wait(lambda: status(down_call, child, "complete"), 15)
                assert done["btBackend"] == "native", done
                verify(dst_dir / "source.bin", job.data)
            seed_call("remove", sgid)
            wait(lambda: status(seed_call, sgid, "removed"), 8)
    print("m681 native x.pe= magnet and bt-seed-unverified passed", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        cases = [cli, multi_resume, sparse, holes, multi_layout, multi_collision,
                 selected, selected_first, selected_resume, no_uploadable_data, padding, padding_resume, bad_padding,
                 peer_rates, stopped_rates,
                 failed_transfer, dht_policy, fallback, tiers, tracker_recovery, tracker_cancel,
                 recovery, restart, ownership,
                 cancel, unlimit, limits, local_check, same_process, queued_resume, direct,
                 m661_options, m662_peer_concurrency, m663_network_and_proxy,
                 m664_crypto_encryption, m681_xpe_and_seed_unverified]
        if sys.argv[2] != "local":
            cases.extend([multi_reference, mixed])
        for case in cases:
            if not sys.argv[3:] or case.__name__ in sys.argv[3:]:
                case(Path(tmp))
