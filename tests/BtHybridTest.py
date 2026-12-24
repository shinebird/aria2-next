"""Hybrid torrents with dual discovery. Tracker, peers and WebSeeds stay on loopback."""
import hashlib
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

from BitTorrentTransferTest import ARIA, client, free_port, seeder, wait
from BtBackendTest import NATIVE, checkpoint, engine, row, source, status, verify
from BtContinueTest import hello, peer, serving, tracker
from BtMetadataTest import magnet
from BtSingleFileTest import frame, read
from BtSwarmTest import Seed
from BtV2PayloadTest import BLOCK, sample, sha, torrent
from BtWebSeedBackendTest import BATCH, add, completed, interval, ranges
from BtWebSeedTest import origin
from TorrentTest import encode

PIECE = 4 * BLOCK
SMALL = sample(BLOCK + 3)
DATA = sample(2 * PIECE + 7)
TRACKER = "http://127.0.0.1:1/announce"


def hybrid(data=DATA):
    return torrent([data], PIECE, True)[0]


def remove(call, gid):
    call("remove", gid)
    wait(lambda: status(call, gid, "removed"), 5)


def admission(root):
    folder = root / "admission"
    meta = hybrid()
    meta[b"announce"] = TRACKER.encode()
    pure = torrent([DATA], PIECE, False)[0]
    pure[b"announce"] = TRACKER.encode()
    missing = {k: v for k, v in meta.items() if k != b"piece layers"}
    raw = encode(meta[b"info"])
    digest = hashlib.sha1(raw).hexdigest()
    uri = magnet(digest, TRACKER) + "&xt=urn:btmh:1220" + sha(raw).hex()
    with engine(folder, "--seed-time=0") as (call, _):
        for t, opts, expected in (
                (meta, {}, "native"),
                (meta, {"bt-backend": "libtorrent"}, "libtorrent"),
                (meta, {"bt-backend": "native"}, "native"),
                (pure, {}, "native"),
                (pure, {"bt-backend": "libtorrent"}, "libtorrent"),
                (pure, {"bt-backend": "native"}, "native"),
                (missing, {"bt-backend": "native"}, "native"),
                ({**missing, b"piece layers": {}}, {"bt-backend": "native"}, "native"),
                (hybrid(), {"bt-backend": "native"}, "libtorrent")):
            gid = add(call, t, pause="true", **opts)
            s = wait(lambda: status(call, gid, "paused"))
            assert s["btBackend"] == expected, s
            remove(call, gid)
        opts = {"bt-backend": "native", "pause": "true", "bt-load-saved-metadata": "true"}
        cache = folder / (digest + ".torrent")
        wrong = uri[:-1] + ("0" if uri[-1] != "0" else "1")
        explicit = uri + "&x.pe=127.0.0.1:1"
        for saved, link, expected, content in (
                (None, uri, "native", False), (None, explicit, "native", False),
                (missing, uri, "native", False), (meta, wrong, "native", False),
                (meta, uri, "native", True), (meta, explicit, "native", True)):
            if saved:
                cache.write_bytes(encode(saved))
            gid = call("addUri", [link], opts)
            s = wait(lambda: status(call, gid, "paused"))
            assert s["infoHash"] == digest and bool(s["files"]) == content, s
            assert s["btBackend"] == expected, s
            remove(call, gid)
    print("PASS ownership, missing layers, online and cached magnets", flush=True)


def retry(root):
    folder = root / "peer"
    with source(folder, "empty") as job, engine(folder, *NATIVE) as (call, _):
        meta = torrent([job.data], job.size, True)[0]
        meta[b"announce"] = job.url.encode()
        job.digest = hashlib.sha1(encode(meta[b"info"])).digest()
        job.empty_hash = sha(encode(meta[b"info"]))[:20]
        seed = Seed(job, "127.0.0.1", "corrupt")
        job.seeds.append(seed)
        gid = add(call, meta)
        s = wait(lambda: status(call, gid, "complete"), 12)
        assert s["btBackend"] == "native" and s["infoHash"] == job.digest.hex(), s
        assert seed.requests.count(seed.requests[0]) == 2, seed.requests
        verify(folder / "a", job.data)
        job.check_transfer(len(job.data), len(job.data) + job.size)
    print("PASS v1 tracker, corrupt peer piece retried and verified", flush=True)


def check_conflict(call, gid):
    s = wait(lambda: (r := call("tellStatus", gid))["status"] == "error" and r, 8)
    assert s["btBackend"] == "native" and s["errorCode"] == "17", s
    assert "Inconsistent v1 and v2" in s["errorMessage"], s
    assert s["completedLength"] == s["uploadLength"] == "0", s


def upgraded_conflict(folder, meta):
    with tracker() as (server, url), socket.socket() as seed, \
            engine(folder, *NATIVE) as (call, proc):
        seed.bind(("127.0.0.1", 0))
        seed.listen()
        seed.settimeout(8)
        server.seed_port = seed.getsockname()[1]
        server.only_hash = hashlib.sha1(encode(meta[b"info"])).digest()
        gid = add(call, {**meta, b"announce": url.encode()})
        with seed.accept()[0] as sock:
            sock.settimeout(6)
            raw = encode(meta[b"info"])
            msg = read(sock, 68)
            assert msg[28:48] == hashlib.sha1(raw).digest() and msg[27] & 0x10
            sock.sendall(hello(sha(raw)[:20].hex()) + frame(5, b"\x80") + frame(1))
            assert read(sock, 5) == frame(2)
            for off in range(0, len(SMALL), BLOCK):
                data = SMALL[off:off + BLOCK]
                assert read(sock, 17) == frame(6, struct.pack("!III", 0, off, len(data)))
                sock.sendall(frame(7, struct.pack("!II", 0, off) + data))
            check_conflict(call, gid)
        path = folder / "a"
        assert not path.exists() or path.stat().st_size == 0
        call("shutdown")
        assert proc.wait(8) == 17


def inconsistent(root):
    for side in ("v1", "v2"):
        meta = hybrid(SMALL)
        info = meta[b"info"]
        if side == "v1":
            info[b"pieces"] = hashlib.sha1(b"wrong").digest()
        else:
            info[b"file tree"][b"a"][b""][b"pieces root"] = sha(b"wrong")
        upgraded_conflict(root / f"conflict-{side}-peer", meta)
        for existing in (False, True):
            folder = root / f"conflict-{side}-{existing}"
            folder.mkdir()
            path = folder / "a"
            if existing:
                path.write_bytes(SMALL)
            with origin(payload=SMALL) as web, origin(payload=SMALL) as backup, \
                    engine(folder, "--bt-backend=native", "--check-integrity=true") as (call, proc):
                gid = add(call, meta, [web.url + "/a", backup.url + "/a"])
                check_conflict(call, gid)
                assert not backup.connections and len(web.gets) == int(not existing)
                if existing:
                    verify(path, SMALL)
                else:
                    # Opening the disk may create an empty destination.
                    assert not path.exists() or path.stat().st_size == 0
                call("shutdown")
                assert proc.wait(8) == 17
    print("PASS contradictory metadata fails before commit, retry or seed", flush=True)


def resume(root):
    folder = root / "resume"
    data = sample(2 * BATCH + 7)
    meta = hybrid(data)
    with origin(lambda i: "body" if i == 1 else "good", payload=data) as web:
        with engine(folder, *NATIVE) as (call, _):
            gid = add(call, meta, [web.url + "/a"], **{"index-out": "1=saved.bin"})
            assert web.stalled.wait(6), call("tellStatus", gid)
            call("pause", gid)
            paused = wait(lambda: status(call, gid, "paused"), 5)
            assert paused["btBackend"] == "native" and int(paused["completedLength"]) == BATCH
            assert checkpoint(folder)[:2] == (gid, BATCH)
            call("saveSession")
        web.release.set()
        path = folder / "saved.bin"
        verify(path, data[:BATCH])
        stamp = path.stat()
        with path.open("r+b") as out:
            out.seek(PIECE)
            out.write(bytes([data[PIECE] ^ 1]))
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            paused = status(call, gid, "paused")
            assert paused["btBackend"] == "native" and int(paused["completedLength"]) == BATCH
            call("unpause", gid)
            completed(call, gid, len(data))
        assert ranges(web)[2:] == [interval(PIECE, 2 * PIECE), interval(BATCH, 2 * BATCH),
                                  interval(2 * BATCH, len(data))], ranges(web)
        verify(path, data)
    print("PASS restart with preserved timestamp repairs only the changed piece", flush=True)


def partial(root):
    folder = root / "partial"
    files = [SMALL, b"", sample(PIECE), sample(PIECE + 7)]
    meta = torrent(files, PIECE, True, tail=True)[0]
    skipped = folder / "root/c"
    skipped.parent.mkdir(parents=True)
    skipped.write_bytes(b"untouched")
    port = free_port()
    with origin(payload={"/files/root/a": SMALL, "/files/root/d": files[3]}) as web:
        for restart in (False, True):
            with engine(folder, "--bt-backend=native", "--allow-overwrite=true",
                        listen=port, restore=(gid,) if restart else ()) as (call, _):
                if restart:
                    call("unpause", gid)
                else:
                    gid = add(call, meta, [web.url + "/files/"],
                              **{"select-file": "1,2,4", "index-out": "4=renamed.bin"})
                serving(call, gid, len(SMALL) + len(files[3]))
                s = status(call, gid)
                assert [int(f["completedLength"]) for f in s["files"]] == [len(SMALL), 0, 0, len(files[3])]
                assert not (folder / "root/.pad").exists()
                verify(folder / "root/a", SMALL)
                verify(folder / "root/b", b"")
                verify(skipped, b"untouched")
                verify(folder / "renamed.bin", files[3])
                # Only the three reconstructible pieces are offered. Their wire
                # data includes zeros which are never read from the WebSeed.
                with peer(port, s["infoHash"], bits=b"\xb0") as sock:
                    for i, offset, data in [(0, BLOCK, SMALL[BLOCK:]), (3, 0, files[3][PIECE:])]:
                        header = struct.pack("!II", i, offset)
                        sock.sendall(frame(6, header + struct.pack("!I", BLOCK)))
                        expected = frame(7, header + data.ljust(BLOCK, b"\0"))
                        assert read(sock, len(expected)) == expected
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"), 6)
                call("saveSession")
        assert [(path, r) for path, r, _ in web.gets] == [
            ("/files/root/a", interval(0, len(SMALL))),
            ("/files/root/d", interval(0, len(files[3])))], ranges(web)
    print("PASS selection, empty file, rename, virtual tails and resumed partial seeding", flush=True)


def changed_seed(root):
    folder = root / "existing"
    folder.mkdir()
    path = folder / "a"
    path.write_bytes(DATA)
    port = free_port()
    meta = hybrid()
    meta[b"announce"] = TRACKER.encode()
    digest = hashlib.sha1(encode(meta[b"info"])).digest()
    with engine(folder, "--bt-backend=native", "--check-integrity=true", listen=port) as (call, proc):
        gid = add(call, meta)
        serving(call, gid, len(DATA))
        with socket.create_connection(("127.0.0.1", port), timeout=6) as sock:
            # Upgrade the handshake but retain full hybrid readback checks.
            request = bytearray(hello(digest.hex()))
            request[27] |= 0x10
            sock.sendall(request)
            reply = read(sock, 68)
            assert reply[28:48] == sha(encode(meta[b"info"]))[:20], reply
            assert read(sock, 6) == frame(5, b"\xe0")
            sock.sendall(frame(2))
            assert read(sock, 5) == frame(1)
            # Change a different block of the requested piece after startup.
            with path.open("r+b") as out:
                out.seek(BLOCK)
                out.write(bytes([DATA[BLOCK] ^ 1]))
            sock.sendall(frame(6, struct.pack("!III", 0, 0, BLOCK)))
            try:
                assert sock.recv(1) == b""
            except ConnectionResetError:
                pass
        s = wait(lambda: (r := call("tellStatus", gid))["status"] == "error" and r, 6)
        assert s["uploadLength"] == "0" and "Corrupt seed piece 0" in s["errorMessage"], s
        call("shutdown")
        assert proc.wait(8) == 1
    print("PASS upgraded seed readback rejects a changed piece", flush=True)


def legacy(root):
    folder = root / "legacy"
    with engine(folder, *NATIVE) as (call, _):
        gid = add(call, hybrid(), [TRACKER], pause="true")
        assert wait(lambda: status(call, gid, "paused"))["btBackend"] == "native"
        call("saveSession")
    row(folder, "INSERT INTO task_proto_ext SELECT task_id,'bt.resume',1,X'00','' "
                "FROM tasks WHERE gid=?", gid)
    with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
        assert status(call, gid, "paused")["btBackend"] == "libtorrent"
    print("PASS legacy checkpoint retains its writer", flush=True)


def relay(root):
    src, folder, dest = root / "origin", root / "relay", root / "recipient"
    src.mkdir()
    dest.mkdir()
    (src / "a").write_bytes(DATA)
    port = free_port()
    with tracker() as (server, url):
        meta = hybrid()
        meta[b"announce"] = url.encode()
        path = root / "relay.torrent"
        path.write_bytes(encode(meta))
        digest = hashlib.sha1(encode(meta[b"info"])).digest()
        with engine(folder, "--bt-backend=native", listen=port) as (call, _):
            with seeder(src, path, server):
                gid = add(call, meta)
                serving(call, gid, len(DATA))
                verify(folder / "a", DATA)
            server.seed_port = port
            result = subprocess.run(client(ARIA, "--stop=15", "-T", path), cwd=dest,
                                    capture_output=True, timeout=24)
            assert result.returncode == 0, (result.stdout, result.stderr)
            verify(dest / "a", DATA)
            wait(lambda: int(status(call, gid)["uploadLength"]) >= len(DATA), 6)
            serving(call, gid, len(DATA))
            remove(call, gid)
        records = [r for r in server.history if r[0] == port]
        keys = {digest, sha(encode(meta[b"info"]))[:20]}
        assert {r[1] for r in records} == keys, records
        for key in keys:
            events = [r for r in records if r[1] == key and r[3] != "update"]
            assert [r[3] for r in events] == ["started", "completed", "stopped"], records
            assert events[-1][4:] == (len(DATA), 0, len(DATA)), records
    print("PASS aria2c to native to aria2c, dual announces and continued seeding", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for case in (admission, retry, inconsistent, resume, partial, changed_seed, legacy):
            case(root)
        if sys.argv[2] != "local":
            relay(root)
