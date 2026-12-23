"""Production pure v2 transfers with independent peers, loopback discovery and libtorrent."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import struct
import tempfile

from BtDhtBackendTest import Node, settings
from BtHybridTest import (BLOCK, DATA, PIECE, SMALL, TRACKER, add, encode, engine, frame,
                          free_port, hello, read, remove, row, sample, serving, sha, status,
                          torrent, tracker, verify, wait)
from BtResumeTest import seeding
from BtV2SeedTest import block, check_block, closed, identities, layers, packet, peer, proof, unchoke
from BtV2SwarmTest import have, incoming, listener, take

NATIVE = "--bt-backend=native"
FILES = [SMALL, b"", sample(PIECE), sample(PIECE + 7)]


def pure(files, url=None):
    meta = torrent(files, PIECE, False)[0]
    if url:
        meta[b"announce"] = url.encode()
    return meta


def digest(meta):
    return sha(encode(meta[b"info"]))


@contextmanager
def source(bridge, meta, bits, initial=b""):
    with bridge.accept()[0] as sock:
        sock.settimeout(6)
        msg = read(sock, 68)
        key = digest(meta)[:20]
        assert msg[28:48] == key and not msg[27] & 0x10, msg
        sock.sendall(hello(key.hex()))
        if initial:
            assert packet(sock) == b"\x05" + initial
        assert packet(sock) == b"\x02"
        sock.sendall(frame(5, bits) + frame(1))
        yield sock


def send(sock, pieces):
    expected = {block(i, off, min(len(data) - off, BLOCK)): data[off:off + BLOCK]
                for i, data in pieces.items() for off in range(0, len(data), BLOCK)}
    while expected:
        req = take(sock)
        assert req in expected, (req, list(expected))
        sock.sendall(frame(7, req[:8] + expected.pop(req)))


def admission(root):
    folder = root / "admission"
    meta = pure([DATA], TRACKER)
    missing = {k: v for k, v in meta.items() if k != b"piece layers"}
    with engine(folder, NATIVE, "--seed-time=0") as (call, _):
        for t, expected in ((pure([SMALL], TRACKER), "native"), (missing, "libtorrent"),
                            ({**meta, b"url-list": b"http://127.0.0.1:1/a"}, "native"),
                            (pure([DATA]), "libtorrent")):
            gid = add(call, t, pause="true")
            s = wait(lambda: status(call, gid, "paused"))
            assert s["btBackend"] == expected and s["infoHash"] == digest(t).hex(), s
            remove(call, gid)
        uri = "magnet:?xt=urn:btmh:1220" + digest(meta).hex() + "&tr=" + TRACKER
        for cached in (False, True):
            if cached:
                (folder / (digest(meta).hex() + ".torrent")).write_bytes(encode(meta))
            gid = call("addUri", [uri], {"pause": "true", "bt-load-saved-metadata": "true"})
            s = wait(lambda: status(call, gid, "paused"))
            assert bool(s["files"]) == cached and s["btBackend"] == ("native" if cached else "libtorrent"), s
            remove(call, gid)
        gid = add(call, meta, pause="true")
        assert wait(lambda: status(call, gid, "paused"))["btBackend"] == "native"
        call("saveSession")
    row(folder, "INSERT INTO task_proto_ext SELECT task_id,'bt.resume',1,X'00','' "
                "FROM tasks WHERE gid=?", gid)
    with engine(folder, NATIVE, "--seed-time=0", restore=(gid,)) as (call, _):
        assert status(call, gid, "paused")["btBackend"] == "libtorrent"
    print("PASS single-piece root, required layers, magnets and legacy writer", flush=True)


def retry(root):
    folder = root / "retry"
    with tracker() as (server, url), listener(server) as bridge, \
            engine(folder, NATIVE, "--seed-time=0") as (call, _):
        meta = pure([SMALL], url)
        gid = add(call, meta)
        with source(bridge, meta, b"\x80") as sock:
            send(sock, {0: SMALL[:-1] + bytes([SMALL[-1] ^ 1])})
            send(sock, {0: SMALL})
            s = wait(lambda: status(call, gid, "complete"), 7)
        assert s["infoHash"] == digest(meta).hex() and s["btBackend"] == "native", s
        assert int(s["completedLength"]) == int(s["totalLength"]) == len(SMALL)
        verify(folder / "a", SMALL)
        assert {r[1] for r in server.history} == {digest(meta)[:20]}
        assert server.history[0][3:] == ("started", 0, PIECE, 0)
        assert [r[3:] for r in server.history[-2:]] == [
            (event, len(SMALL) * 2, 0, 0) for event in ("completed", "stopped")]
    print("PASS corrupt short tail, whole-piece retry, aligned left and real bytes", flush=True)


def partial(root):
    folder, port = root / "partial", free_port()
    skipped = folder / "root/c"
    skipped.parent.mkdir(parents=True)
    skipped.write_bytes(b"untouched")
    tail = FILES[-1]
    total = len(SMALL) + len(tail)
    opts = (NATIVE, "--allow-overwrite=true")
    with tracker() as (server, url), listener(server) as bridge:
        meta = pure(FILES, url)
        with engine(folder, *opts, listen=port) as (call, _):
            gid = add(call, meta, **{"select-file": "1,2,4", "index-out": "4=renamed.bin"})
            with source(bridge, meta, b"\x80") as sock:
                send(sock, {0: SMALL})
                assert packet(sock) == have(0)[4:]
                call("pause", gid)
                s = wait(lambda: status(call, gid, "paused"))
                assert int(s["completedLength"]) == len(SMALL), s
                closed(sock)
            call("saveSession")
        assert row(folder, "SELECT total_length, downloaded_bytes, payload_blob FROM tasks "
                   "JOIN task_proto_ext USING(task_id) WHERE proto_ns='bt.cobalt.selection'") == (
                       total, len(SMALL), b"\x80")
        with engine(folder, *opts, listen=port, restore=(gid,)) as (call, _):
            s = status(call, gid, "paused")
            assert s["btBackend"] == "native" and int(s["completedLength"]) == len(SMALL), s
            assert int(call("getFiles", gid)[0]["completedLength"]) == len(SMALL)
            call("unpause", gid)
            with source(bridge, meta, b"\xf0", initial=b"\x80") as sock:
                send(sock, {2: tail[:PIECE], 3: tail[PIECE:]})
                serving(call, gid, total)
            with peer(port, meta, bits=b"\xb0", host="::1") as reader:
                proof(reader, layers(tail), (0, 4, 4, 2))
                proof(reader, layers(FILES[2]), (0, 0, 2, 1), reject=True)
                unchoke(reader)
                reader.sendall(frame(6, block(1)))
                assert packet(reader) == b"\x10" + block(1)
                check_block(reader, block(0, BLOCK, 3), SMALL[-3:])
                check_block(reader, block(0, BLOCK), SMALL[-3:].ljust(BLOCK, b"\0"))
                check_block(reader, block(0, 2 * BLOCK), bytes(BLOCK))
                check_block(reader, block(3), tail[-7:].ljust(BLOCK, b"\0"))
                remove(call, gid)
                closed(reader)
        records = server.history
        assert all(r[1] == digest(meta)[:20] and r[3] != "completed" for r in records), records
        assert records[-1][3:6] == ("stopped", len(tail), PIECE), records
        verify(folder / "root/a", SMALL)
        verify(folder / "root/b", b"")
        verify(folder / "renamed.bin", tail)
        verify(skipped, b"untouched")
        assert not (folder / "root/.pad").exists() and not (folder / "root/d").exists()
    print("PASS selected files, SQLite, restart, IPv6 proofs, virtual tails and handoff", flush=True)


def interop(root):
    files = [*FILES, FILES[-1]]
    for backend, other in (("native", "libtorrent"), ("libtorrent", "native")):
        folder, port = root / backend, free_port()
        src, dest = folder / "src", folder / "dest"
        (src / "root").mkdir(parents=True)
        for name, data in zip("abcde", files):
            (src / "root" / name).write_bytes(data)
        with tracker() as (server, url), engine(src, "--bt-backend=" + backend,
                                                "--check-integrity=true", listen=port) as (seed, _):
            server.seed_port = port
            meta = pure(files, url)
            gid = add(seed, meta)
            wait(lambda: seeding(seed, gid))
            assert status(seed, gid)["btBackend"] == backend
            with engine(dest, "--bt-backend=" + other, "--seed-time=0") as (call, _):
                down = add(call, meta)
                s = wait(lambda: status(call, down, "complete"), 14)
                assert s["btBackend"] == other and s["infoHash"] == digest(meta).hex(), s
                assert int(s["completedLength"]) == int(s["totalLength"]) == sum(map(len, files))
                for name, data in zip("abcde", files):
                    verify(dest / "root" / name, data)
            assert {r[1] for r in server.history} == {digest(meta)[:20]}
            remove(seed, gid)
        print("PASS", backend, "to", other, "including repeated roots and empty files", flush=True)


def recheck(root):
    folder, port = root / "recheck", free_port()
    opts = (NATIVE, "--seed-time=0")
    with tracker() as (server, url), listener(server) as bridge:
        meta = pure([DATA], url)
        with engine(folder, *opts) as (call, _):
            gid = add(call, meta)
            with source(bridge, meta, b"\xc0") as sock:
                send(sock, {0: DATA[:PIECE], 1: DATA[PIECE:2 * PIECE]})
                wait(lambda: int(status(call, gid)["completedLength"]) == 2 * PIECE, 6)
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"))
            call("saveSession")
        path = folder / "a"
        stamp = path.stat()
        with path.open("r+b") as out:
            out.seek(PIECE)
            out.write(bytes([DATA[PIECE] ^ 1]))
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with engine(folder, *opts, restore=(gid,), listen=port) as (call, _):
            assert int(status(call, gid, "paused")["completedLength"]) == 2 * PIECE
            call("unpause", gid)
            with source(bridge, meta, b"\x80", initial=b"\x80"), \
                    incoming(port, meta, "direct", "::1", initial=b"\x80") as sock:
                proof(sock, layers(DATA), (0, 0, 4, 3))
                proof(sock, layers(DATA), (0, 4, 4, 3), reject=True)
                sock.sendall(frame(5, b"\xe0") + frame(1))
                send(sock, {1: DATA[PIECE:2 * PIECE], 2: DATA[-7:]})
                wait(lambda: status(call, gid, "complete"), 6)
            verify(path, DATA)
        assert server.history[-1][3:6] == ("stopped", PIECE + 7, 0)
    print("PASS same-size, same-timestamp damage found on unpause", flush=True)


def discovery(root):
    folder, port = root / "discovery", free_port()
    with Node() as v4, Node("::1") as v6, tracker() as (server, url), listener(server) as bridge, \
            engine(folder, *settings(v4, v6), listen=port) as (call, _):
        private = pure([SMALL], url)
        private[b"info"][b"private"] = 1
        gid = add(call, private, **{"index-out": "1=private.bin"})
        with source(bridge, private, b"\x80") as sock:
            send(sock, {0: SMALL})
            wait(lambda: status(call, gid, "complete"), 6)
        verify(folder / "private.bin", SMALL)
        assert not v4.pings and not v6.pings

        meta = pure([DATA])
        key = digest(meta)[:20]
        v4.peers[key] = socket.inet_aton("127.0.0.1") + struct.pack("!H", server.seed_port)
        gid = add(call, meta, **{"seed-time": "1"})
        with source(bridge, meta, b"\xe0") as sock:
            send(sock, {0: DATA[:PIECE], 1: DATA[PIECE:2 * PIECE], 2: DATA[-7:]})
            serving(call, gid, len(DATA))
        verify(folder / "a", DATA)
        for node in (v4, v6):
            wait(lambda: node.announces, 6)
            assert node.announces == [(key, port)]
            assert [q[0] for q in node.queries] == [key]
        with socket.create_connection(("127.0.0.1", port), timeout=5) as bad:
            bad.sendall(hello(identities(meta)[0].hex()))
            closed(bad)
        with peer(port, meta) as reader:
            proof(reader, layers(DATA), (2, 0, 2, 1))
            proof(reader, layers(DATA), (0, 0, 8, 3))
            unchoke(reader)
            check_block(reader, block(2, 0, 7), DATA[-7:])
        remove(call, gid)
    print("PASS private isolation, trackerless DHT, single identity and proofs", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        for case in (admission, retry, partial, recheck, discovery, interop):
            case(Path(tmp))
