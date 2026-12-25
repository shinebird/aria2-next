"""Native BT seeding through the real CLI, RPC and a loopback-only tracker."""
import base64
from contextlib import contextmanager
import http.server
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse

from BitTorrentTransferTest import (ARIA, BODY, DATA, EXE, TAIL, Tracker, client, free_port,
                                    notifications, seeder, torrent, wait)
from BtBackendTest import FLAGS, encode, engine, many_info, many_source, row, source, status, verify
from BtResumeTest import PAYLOAD, seeding
from BtSingleFileTest import frame, read

NATIVE = "--bt-backend=native"
LOCAL = (NATIVE, "--check-integrity=true")
BLOCK = 16384


class Recorder(Tracker):
    def do_GET(self):
        try:
            self.respond()
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            # The other identity may already have supplied the last proof.
            if not self.path.startswith("/announce"):
                raise

    def respond(self):
        if self.path.startswith("/announce"):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, encoding="latin1")
            self.server.history.append((int(q["port"][0]), q["info_hash"][0].encode("latin1"),
                                        q["peer_id"][0], q.get("event", ["update"])[0],
                                        int(q["downloaded"][0]), int(q["left"][0]),
                                        int(q["uploaded"][0])))
            # Control which swarm supplies the endpoint independently of reply order.
            key = getattr(self.server, "only_hash", None)
            if key is not None and q["info_hash"][0].encode("latin1") != key:
                body = encode({b"interval": 120, b"peers": b""})
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        super().request_data()


@contextmanager
def tracker():
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Recorder) as server:
        server.history = []
        server.seed_port = free_port()
        server.ready = threading.Event()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server, f"http://127.0.0.1:{server.server_port}/announce"
        except BaseException:
            print("tracker", server.history[-12:], flush=True)
            raise
        finally:
            server.shutdown()


def add(call, raw, **opts):
    return call("addTorrent", base64.b64encode(raw).decode(), [], opts)


def serving(call, gid, length):
    wait(lambda: seeding(call, gid))
    s = call("tellStatus", gid)
    assert s["gid"] == gid and s["btBackend"] == "native" and s["status"] == "active", s
    assert int(s["completedLength"]) == int(s["totalLength"]) == length, s


def relay(root, multi):
    folder = root / ("multi" if multi else "single")
    src, out = folder / "origin", folder / "consumer"
    src.mkdir(parents=True)
    out.mkdir()
    if multi:
        (src / "data/sub").mkdir(parents=True)
        (src / "data/first.dat").write_bytes(DATA)
        (src / "data/sub/tail.dat").write_bytes(TAIL)
    else:
        (src / "data").write_bytes(BODY)
    with tracker() as (server, url):
        raw, digest = torrent("data", BODY, url, multi)
        path = folder / "source.torrent"
        path.write_bytes(raw)
        port = free_port()
        with engine(folder, NATIVE, listen=port) as (call, _), notifications(call.port) as events:
            with seeder(src, path, server):
                gid = add(call, raw, **{"seed-ratio": "1"})
                serving(call, gid, len(BODY))
                assert [r[3] for r in server.history if r[0] == port] == ["started", "completed"]
            # The original process has exited. The tracker now returns only the native GID.
            server.seed_port = port
            got = subprocess.run(client(ARIA, "--quiet=true", "-T", path), cwd=out, timeout=27)
            assert got.returncode == 0, got.returncode
            s = wait(lambda: status(call, gid, "complete"))
            assert int(s["uploadLength"]) == len(BODY) and s["btBackend"] == "native", s
            observed = events(gid)
            assert observed == ["aria2.onDownloadStart", "aria2.onBtDownloadComplete",
                                "aria2.onDownloadComplete"], observed
            history = [r for r in server.history if r[0] == port]
            assert {r[1] for r in history} == {bytes.fromhex(digest)}
            assert len({r[2] for r in history}) == 1
            assert [r[3:] for r in history] == [
                ("started", 0, len(BODY), 0), ("completed", len(BODY), 0, 0),
                ("stopped", len(BODY), 0, len(BODY))], history
        for dest in (folder, out):
            if multi:
                verify(dest / "data/first.dat", DATA)
                verify(dest / "data/sub/tail.dat", TAIL)
            else:
                verify(dest / "data", BODY)
        print("aria2c -> native -> aria2c", folder.name, gid, port, flush=True)


def hello(digest):
    return b"\x13BitTorrent protocol" + bytes(8) + bytes.fromhex(digest) + b"X" * 20


@contextmanager
def peer(port, digest, host="127.0.0.1", bits=None):
    with socket.create_connection((host, port), timeout=8) as sock:
        sock.sendall(hello(digest))
        assert read(sock, 68)[:20] == b"\x13BitTorrent protocol"
        size = int.from_bytes(read(sock, 4), "big")
        message = read(sock, size)
        assert message[0] == 5
        if bits is not None:
            assert message[1:] == bits, message
        sock.sendall(frame(2))
        assert read(sock, 5) == frame(1)
        yield sock


def request(sock, data, i):
    length = min(BLOCK, len(data) - i * BLOCK)
    sock.sendall(frame(6, struct.pack("!III", i, 0, length)))


def receive(sock, data, pending):
    while pending:
        n = int.from_bytes(read(sock, 4), "big")
        assert 1 <= n <= BLOCK + 9, n
        msg = read(sock, n)
        if msg in (b"\x00", b"\x01"):  # libtorrent can choke and unchoke during startup
            continue
        assert msg[0] == 7 and n > 9
        i, offset = struct.unpack("!II", msg[1:9])
        assert i in pending and offset == 0 and msg[9:] == data[i * BLOCK:(i + 1) * BLOCK]
        pending.remove(i)


def block(sock, data, i=0):
    request(sock, data, i)
    receive(sock, data, {i})


def closed(sock):
    try:
        assert sock.recv(1) == b""
    except ConnectionError:
        pass


def selective_relay(root):
    folder = root / "selective-relay"
    src, out = folder / "origin", folder / "consumer"
    (src / "many").mkdir(parents=True)
    out.mkdir()
    parts = [b"x" * (2 * BLOCK), b"y" * (5 * BLOCK)]
    for i, part in enumerate(parts):
        (src / "many" / str(i)).write_bytes(part)
    with tracker() as (server, url):
        data, info = many_info(parts)
        raw = encode({b"info": info, b"announce": url.encode()})
        path = folder / "input.torrent"
        path.write_bytes(raw)
        port = free_port()
        with engine(folder, NATIVE, listen=port) as (call, _):
            with seeder(src, path, server):
                gid = add(call, raw, **{"select-file": "2", "index-out": "2=selected.bin"})
                serving(call, gid, len(parts[1]))
            # Only the native partial source remains. The consumer also selects file 2.
            server.seed_port = port
            got = subprocess.run(client(ARIA, "--quiet=true", "--select-file=2", "-T", path),
                                 cwd=out, timeout=27)
            assert got.returncode == 0
            verify(out / "many/1", parts[1])
            verify(folder / "selected.bin", parts[1])
            assert not (folder / "many").exists()
            serving(call, gid, len(parts[1]))
            call("remove", gid)
            wait(lambda: status(call, gid, "removed"))
            history = [r for r in server.history if r[0] == port]
            assert len({r[2] for r in history}) == 1
            assert [r[3:] for r in history] == [
                ("started", 0, len(data), 0),
                ("stopped", len(parts[1]), len(parts[0]), len(parts[1]))], history
    print("aria2c -> selective native seed -> aria2c, unchanged tracker session", flush=True)


def selective_restart(root):
    folder = root / "selective-restart"
    port = free_port()
    with source(folder) as job:
        payload = BODY[:5 * BLOCK]
        many_source(job, [b"x" * (2 * BLOCK), payload])
        target = folder / "many/1"
        digest = job.digest.hex()
        with engine(folder, NATIVE, listen=port) as (call, _):
            gid = job.add(call, **{"select-file": "2"})
            serving(call, gid, len(payload))
            assert job.seeds[0].requests == [(i, 0) for i in range(2, 7)]
            with peer(port, digest, bits=b"\x3e") as sock:
                request(sock, job.data, 0)
                block(sock, job.data, 2)
            wait(lambda: ("update", len(payload), 2 * BLOCK) in job.events, 8)
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"))
        assert [e[0] for e in job.events if e[0] != "update"] == ["started", "stopped"]
        assert job.events[-1] == ("stopped", len(payload), 2 * BLOCK)
        job.seeds[0].requests.clear()
        job.events.clear()
        target.write_bytes(payload[:BLOCK] + b"!" + payload[BLOCK + 1:])
        with engine(folder, NATIVE, listen=port, restore=(gid,)) as (call, _):
            assert int(status(call, gid, "paused")["uploadLength"]) == BLOCK
            assert call("changeOption", gid, {"seed-ratio": "0.5"}) == "OK"
            call("unpause", gid)
            serving(call, gid, len(payload))
            assert job.seeds[0].requests == [(3, 0)], job.seeds[0].requests
            verify(target, payload)
            # Three blocks including the one before restart reach half of five, not seven.
            with peer(port, digest, bits=b"\x3e") as sock:
                block(sock, job.data, 3)
                block(sock, job.data, 6)
            final = wait(lambda: status(call, gid, "complete"), 8)
            assert int(final["uploadLength"]) == 3 * BLOCK
            assert job.events[0] == ("started", 0, 3 * BLOCK)
            assert job.events[-1] == ("stopped", BLOCK, 2 * BLOCK)
            assert not any(e[0] == "completed" for e in job.events)
        assert not (folder / "many/0").exists()
    print("partial seed bitmap, periodic left, repair and cumulative selected ratio", flush=True)


def shared(root):
    folder = root / "shared"
    folder.mkdir()
    port = free_port()
    with tracker() as (server, url), engine(folder, *LOCAL, listen=port) as (call, _):
        a, h1 = torrent("one", DATA, url)
        b, h2 = torrent("two", TAIL, url)
        (folder / "one").write_bytes(DATA)
        (folder / "two").write_bytes(TAIL)
        x, y = add(call, a), add(call, b)
        serving(call, x, len(DATA))
        serving(call, y, len(TAIL))
        with socket.create_connection(("127.0.0.1", port), timeout=4) as bad:
            bad.sendall(hello("00" * 20))
            closed(bad)
        with peer(port, h1) as first, peer(port, h2, "::1") as second:
            block(first, DATA)
            block(second, TAIL, 1)
            assert len(call("getPeers", x)) == len(call("getPeers", y)) == 1
            remote = call("getPeers", y)[0]
            assert remote["ip"] == "::1" and remote["peerId"] == "58" * 20, remote
            assert remote["amChoking"] == "false" and remote["peerChoking"] == "true", remote
            with socket.create_connection(("127.0.0.1", port), timeout=5) as old:
                old.sendall(hello(h1)[:20])
                call("pause", x)
                wait(lambda: status(call, x, "paused"))
                closed(first)
                call("unpause", x)
                serving(call, x, len(DATA))
                old.sendall(hello(h1)[20:])
                closed(old)
            call("remove", x)
            wait(lambda: status(call, x, "removed"))
            block(second, TAIL, 2)
            assert int(call("tellStatus", y)["uploadLength"]) == 2 * BLOCK
        call("remove", y)
        wait(lambda: status(call, y, "removed"))
        assert {r[0] for r in server.history} == {port}
        assert [r[3] for r in server.history if r[1] == bytes.fromhex(h1)] == [
            "started", "stopped", "started", "stopped"]
        print("shared IPv4/IPv6 port, peer ownership, pause and removal", port, flush=True)


def restart(root):
    folder = root / "restart"
    folder.mkdir()
    file = folder / "existing"
    file.write_bytes(BODY)
    port = free_port()
    with tracker() as (server, url):
        raw, digest = torrent(file.name, BODY, url)
        with engine(folder, *LOCAL, "-j1", "--bt-detach-seed-only=false",
                    listen=port) as (call, _):
            gid = add(call, raw, **{"bt-enable-hook-after-hash-check": "true"})
            serving(call, gid, len(BODY))
            queued = call("addUri", [url.replace("/announce", "/plain")])
            with peer(port, digest) as sock:
                block(sock, BODY)
                wait(lambda: int(call("tellStatus", gid)["uploadSpeed"]) > 0, 5)
                assert int(call("getPeers", gid)[0]["uploadSpeed"]) > 0
                assert int(call("getGlobalStat")["uploadSpeed"]) > 0
                time.sleep(1.1)
            assert status(call, queued, "waiting")
        assert row(folder, "SELECT seed_seconds FROM tasks WHERE gid=?", gid)[0] >= 1
        assert server.history[-1][3:] == ("stopped", 0, 0, BLOCK)
        with engine(folder, NATIVE, "-j1", "--bt-detach-seed-only=true", listen=port,
                    restore=(gid, queued)) as (call, _):
            serving(call, gid, len(BODY))
            wait(lambda: status(call, queued, "complete"))
            assert int(call("tellStatus", gid)["uploadLength"]) == BLOCK
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"))
        with engine(folder, NATIVE, listen=port, restore=(gid,)) as (call, _), \
                notifications(call.port) as events:
            assert int(status(call, gid, "paused")["uploadLength"]) == BLOCK
            call("changeOption", gid, {"seed-ratio": "0.25", "bt-enable-hook-after-hash-check": "true"})
            call("unpause", gid)
            serving(call, gid, len(BODY))
            with peer(port, digest) as sock:
                block(sock, BODY, 1)
            assert int(wait(lambda: status(call, gid, "complete"))["uploadLength"]) == 2 * BLOCK
            assert "aria2.onBtDownloadComplete" not in events(gid)
        assert [r[3] for r in server.history] == ["started", "stopped"] * 3
        assert server.history[-1][3:] == ("stopped", 0, 0, BLOCK)
        print("seeding and paused restart, queue, upload speed, ratio, notifications", flush=True)


def cli(root):
    folder = root / "cli"
    folder.mkdir()
    file = folder / "existing"
    file.write_bytes(BODY)
    timestamp = file.stat().st_mtime_ns
    port = free_port()
    with tracker() as (server, url):
        raw, _ = torrent(file.name, BODY, url)
        path = folder / "in.torrent"
        path.write_bytes(raw)
        args = [EXE, *FLAGS, *LOCAL, "--resume-db=state.db", f"--listen-port={port}",
                "--seed-ratio=0", "--seed-time=0.04", "-T", path]
        file.chmod(0o444)
        try:
            for extra in (["--bt-hash-check-seed=false"], []):
                start = time.monotonic()
                got = subprocess.run([*args, *extra], cwd=folder, capture_output=True, timeout=16)
                assert got.returncode == 0, (got.returncode, got.stdout, got.stderr)
                if extra:
                    assert not server.history
                else:
                    assert 2.3 <= time.monotonic() - start < 16
                    assert [r[3:] for r in server.history] == [
                        ("started", 0, 0, 0), ("stopped", 0, 0, 0)]
                assert timestamp == file.stat().st_mtime_ns
                verify(file, BODY)
        finally:
            file.chmod(0o644)
        print("CLI read-only local file, disabled local seeding and seed-time", flush=True)


def conflict(root):
    with tracker() as (server, url):
        for first, second in (("native", "libtorrent"), ("libtorrent", "native")):
            folder = root / first
            folder.mkdir()
            (folder / "present").write_bytes(BODY)
            port = free_port()
            with engine(folder, *LOCAL, listen=port) as (call, _):
                key = add(call, torrent("present", BODY, url)[0], **{"bt-backend": first})
                wait(lambda: seeding(call, key))
                assert call("tellStatus", key)["btBackend"] == first
                failed = add(call, torrent("absent", TAIL, url)[0], **{"bt-backend": second})
                wait(lambda: call("tellStatus", failed)["status"] == "error")
                failure = call("tellStatus", failed)
                assert "port reserved" in failure["errorMessage"], failure
                assert not (folder / "absent").exists()
                assert seeding(call, key)
                call("removeDownloadResult", failed)
        print("single-port conflict before output creation in both orders", flush=True)


def pair():
    # Both ends of a contiguous range must be available for the two backends.
    for _ in range(40):
        high = free_port()
        try:
            with socket.socket() as wild, socket.socket() as loop:
                wild.bind(("", high - 1))
                loop.bind(("127.0.0.1", high - 1))
            return high - 1, high
        except OSError:
            pass
    raise AssertionError("No adjacent BT ports")


def mixed(root):
    folder = root / "mixed"
    folder.mkdir()
    data = PAYLOAD[:2 << 20]
    for name in ("native.bin", "legacy.bin"):
        (folder / name).write_bytes(data)
    with tracker() as (server, url):
        low, high = pair()
        server.seed_port = low
        with engine(folder, *LOCAL, "--max-overall-upload-limit=768K",
                    "--max-bt-upload-limit=512K", listen=f"{low}-{high}") as (call, _):
            raw, nh = torrent("native.bin", data, url)
            native = add(call, raw, **{"max-upload-limit": "384K"})
            serving(call, native, len(data))
            raw, lh = torrent("legacy.bin", data, url)
            legacy = add(call, raw, **{"bt-backend": "libtorrent"})
            wait(lambda: seeding(call, legacy))
            assert status(call, legacy)["btBackend"] == "libtorrent"
            wait(lambda: {r[0] for r in server.history} == {low, high})
            with peer(high, nh) as a, peer(low, lh) as b:
                start = time.monotonic()
                for base in range(0, 96, 8):
                    batch = range(base, base + 8)
                    for i in batch:
                        request(a, data, i)
                        request(b, data, i)
                    receive(a, data, set(batch))
                    receive(b, data, set(batch))
                elapsed = time.monotonic() - start
                print("mixed transfer", elapsed, flush=True)
                assert 4.7 < elapsed < 15, elapsed
            call("remove", legacy)
            wait(lambda: status(call, legacy, "removed"))
            with peer(high, nh) as a:
                start = time.monotonic()
                for i in range(64):
                    block(a, data, i)
                elapsed = time.monotonic() - start
                print("native task cap after legacy removal", elapsed, flush=True)
                assert 2.1 < elapsed < 3.9, elapsed
            call("remove", native)
            wait(lambda: status(call, native, "removed"))


def occupied(root):
    folder = root / "occupied"
    with tracker() as (server, url), socket.socket() as a, socket.socket() as b:
        lo, hi = pair()
        a.bind(("", lo))
        b.bind(("", hi))
        a.listen()
        b.listen()
        with engine(folder, NATIVE, listen=f"{lo}-{hi}") as (call, _):
            gid = add(call, torrent("out", BODY, url)[0])
            wait(lambda: call("tellStatus", gid)["status"] == "error")
            s = call("tellStatus", gid)
            assert "Native BT listen" in s["errorMessage"] and s["btBackend"] == "native", s
            assert not (folder / "out").exists() and not server.history
            call("removeDownloadResult", gid)
        print("exhausted listen range, no tracker or output", flush=True)


def recheck(root):
    folder = root / "repair"
    folder.mkdir()
    src = folder / "original"
    src.mkdir()
    (src / "existing").write_bytes(BODY)
    file = folder / "existing"
    file.write_bytes(BODY)
    port = free_port()
    with tracker() as (server, url):
        raw, digest = torrent(file.name, BODY, url)
        path = src / "in.torrent"
        path.write_bytes(raw)
        with engine(folder, *LOCAL, listen=port) as (call, _):
            gid = add(call, raw)
            serving(call, gid, len(BODY))
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"))
        file.write_bytes(BODY[:BLOCK] + b"!" + BODY[BLOCK + 1:])
        server.history.clear()
        with seeder(src, path, server), engine(folder, NATIVE, listen=port,
                                                restore=(gid,)) as (call, _):
            call("unpause", gid)
            serving(call, gid, len(BODY))
            verify(file, BODY)
            with peer(port, digest) as sock:
                block(sock, BODY, 1)
            call("remove", gid)
            wait(lambda: status(call, gid, "removed"))
            history = [r[3:] for r in server.history if r[0] == port]
            missing = BLOCK
            assert history == [("started", 0, missing, 0), ("completed", missing, 0, 0),
                               ("stopped", missing, 0, BLOCK)], history
            verify(file, BODY)
        print("damaged checkpoint repaired before sharing", flush=True)


def change_limit(root):
    folder = root / "limits"
    folder.mkdir()
    (folder / "origin").write_bytes(BODY)
    (folder / "other").write_bytes(TAIL)
    with tracker() as (server, url):
        lo, hi = pair()
        server.seed_port = lo
        with engine(folder, *LOCAL, "--max-overall-upload-limit=1",
                    listen=f"{lo}-{hi}") as (call, _):
            # Exercise the reverse startup order. A legacy seed without peers is idle.
            old = add(call, torrent("other", TAIL, url)[0], **{"bt-backend": "libtorrent"})
            wait(lambda: seeding(call, old))
            raw, digest = torrent("origin", BODY, url)
            gid = add(call, raw)
            serving(call, gid, len(BODY))
            wait(lambda: {r[0] for r in server.history} == {lo, hi})
            with peer(hi, digest) as a, peer(hi, digest, "::1") as b:
                block(a, BODY)
                request(a, BODY, 1)
                request(b, BODY, 2)
                time.sleep(.35)
                assert int(status(call, gid)["uploadLength"]) == BLOCK
                assert len(call("getPeers", gid)) == 2
                a.sendall(frame(8, struct.pack("!III", 1, 0, BLOCK)) + frame(3))
                assert read(a, 5) == frame(0)
                call("changeGlobalOption", {"max-overall-upload-limit": "0"})
                receive(b, BODY, {2})
                wait(lambda: int(status(call, gid)["uploadLength"]) == 2 * BLOCK)
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"))
                closed(a)
                closed(b)
            assert seeding(call, old)
            call("remove", old)
            call("remove", gid)
            wait(lambda: status(call, old, "removed"))
        print("legacy first, concurrent peers, cancellation and live upload limit", flush=True)


def elapsed_seed(root):
    folder = root / "elapsed"
    src = root / "source"
    src.mkdir()
    (src / "payload").write_bytes(BODY)
    port = free_port()
    args = (NATIVE, "--bt-hash-check-seed=false", "--seed-time=0.1")
    with tracker() as (server, url):
        raw, _ = torrent("payload", BODY, url)
        path = src / "in.torrent"
        path.write_bytes(raw)
        with seeder(src, path, server), engine(folder, *args, listen=port) as (call, _):
            key = add(call, raw)
            serving(call, key, len(BODY))
            time.sleep(2.1)
            call("pause", key)
            wait(lambda: status(call, key, "paused"))
        assert row(folder, "SELECT seed_seconds FROM tasks WHERE gid=?", key)[0] >= 2
        time.sleep(1.7)
        # This was a download, not a new local seed. Its previous duration counts,
        # while the time spent paused and the restart do not.
        with engine(folder, *args, listen=port, restore=(key,)) as (call, _), \
                notifications(call.port) as events:
            assert status(call, key, "paused")
            start = time.monotonic()
            call("unpause", key)
            serving(call, key, len(BODY))
            wait(lambda: status(call, key, "complete"), 9)
            elapsed = time.monotonic() - start
            assert 2.7 < elapsed < 5.6, elapsed
            assert "aria2.onBtDownloadComplete" not in events(key)
        assert [r[3] for r in server.history if r[0] == port] == [
            "started", "completed", "stopped", "started", "stopped"]
        print("downloaded seed duration after restart", elapsed, flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        relay(root, False)
        relay(root, True)
        selective_relay(root)
        selective_restart(root)
        shared(root)
        restart(root)
        cli(root)
        conflict(root)
        mixed(root)
        occupied(root)
        recheck(root)
        change_limit(root)
        elapsed_seed(root)
