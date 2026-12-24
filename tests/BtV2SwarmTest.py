"""Hybrid download connections, using a private loopback tracker and independent wire peers."""
from contextlib import contextmanager
from pathlib import Path
import select
import socket
import struct
import tempfile
import time

from BtHybridTest import (BLOCK, DATA, PIECE, SMALL, add, engine, frame, free_port, hello, hybrid,
                          read, remove, sample, serving, status, torrent, tracker, verify, wait)
from BtResumeTest import seeding
from BtV2SeedTest import (block, check_block, closed, identities, layers, packet, peer, proof,
                          seed, unchoke)


@contextmanager
def listener(server):
    with socket.socket() as bridge:
        bridge.bind(("127.0.0.1", 0))
        bridge.listen()
        bridge.settimeout(10)
        server.seed_port = bridge.getsockname()[1]
        yield bridge


@contextmanager
def outgoing(bridge, meta, bits=b"", v2=True, initial=b""):
    first, second = identities(meta)
    with bridge.accept()[0] as sock:
        sock.settimeout(6)
        msg = read(sock, 68)
        assert msg[28:48] == first and msg[27] & 0x10, msg
        sock.sendall(hello((second if v2 else first).hex()))
        if initial:
            assert packet(sock) == b"\x05" + initial
        assert packet(sock) == b"\x02"
        if bits:
            sock.sendall(frame(5, bits) + frame(1))
        yield sock


@contextmanager
def download(folder, *options):
    port = free_port()
    meta = hybrid()
    with tracker() as (server, url), listener(server) as bridge, \
            engine(folder, "--bt-backend=native", "--seed-time=0",
                   *options, listen=port) as (call, _):
        server.only_hash = identities(meta)[0]
        meta[b"announce"] = url.encode()
        gid = add(call, meta)
        yield call, gid, bridge, port, meta
        assert {r[1] for r in server.history} == set(identities(meta)), server.history


@contextmanager
def incoming(port, meta, mode, host="127.0.0.1", initial=b""):
    first, second = identities(meta)
    with socket.create_connection((host, port), timeout=6) as sock:
        msg = bytearray(hello((second if mode == "direct" else first).hex()))
        if mode == "upgrade":
            msg[27] |= 0x10
        msg[-20:] = bytes([ord(mode[0])]) * 20
        sock.sendall(msg)
        reply = read(sock, 68)
        assert reply[28:48] == (first if mode == "v1" else second), reply
        if initial:
            assert packet(sock) == b"\x05" + initial
        assert packet(sock) == b"\x02"
        yield sock


def take(sock):
    while True:
        msg = packet(sock)
        if msg[0] != 4:
            assert msg[0] == 6, msg[:32]
            return msg[1:]


def piece(req):
    index, off, size = struct.unpack("!III", req)
    start = index * PIECE + off
    data = DATA[start:start + size]
    assert len(data) == size
    return frame(7, req[:8] + data)


def have(index):
    return frame(4, struct.pack("!I", index))


def finish(sock, call, gid, folder):
    sock.sendall(have(1) + have(2))
    wanted = {block(1, off) for off in range(0, PIECE, BLOCK)} | {block(2, 0, 7)}
    while wanted:
        req = take(sock)
        assert req in wanted, (req, wanted)
        wanted.remove(req)
        sock.sendall(piece(req))
    s = wait(lambda: status(call, gid, "complete"), 7)
    assert s["btBackend"] == "native" and int(s["completedLength"]) == len(DATA), s
    verify(folder / "a", DATA)


def transfer(root):
    folder = root / "transfer"
    tree = layers(DATA)
    with download(folder) as (call, gid, bridge, port, meta), \
            outgoing(bridge, meta, b"\x80") as primary:
        ranges = [take(primary) for _ in range(4)]
        assert ranges == [block(0, off) for off in range(0, PIECE, BLOCK)]
        with incoming(port, meta, "v1") as other, incoming(port, meta, "direct", "::1") as reader:
            # The second peer is ready but all four blocks already have owners.
            other.sendall(frame(5, b"\x80") + frame(1))
            wait(lambda: sum(p["peerChoking"] == "false" for p in call("getPeers", gid)) == 2, 5)
            reader.sendall(frame(6, block(0)))
            assert packet(reader) == b"\x10" + block(0)
            proof(reader, tree, (2, 0, 2, 1))
            proof(reader, tree, (0, 0, 4, 1), reject=True)

            primary.sendall(piece(ranges[2]) + frame(16, ranges[1]))
            assert take(other) == ranges[1]
            # Sent requests survive the choke. Only one is explicitly refused.
            primary.sendall(frame(0) + piece(ranges[0]) + frame(16, ranges[3]))
            assert take(other) == ranges[3]
            other.sendall(piece(ranges[3]) + piece(ranges[1]))
            assert packet(reader) == have(0)[4:]
            assert packet(primary) == have(0)[4:]
            verify(folder / "a", DATA[:PIECE])
            proof(reader, tree, (0, 0, 4, 3))
            proof(reader, tree, (0, 0, 8, 3), reject=True)
            assert status(call, gid)["uploadLength"] == "0"
            unchoke(reader)
            check_block(reader, ranges[1], DATA[BLOCK:2 * BLOCK])
            wait(lambda: int(status(call, gid)["uploadLength"]) == BLOCK, 4)
            primary.sendall(frame(1))
            finish(primary, call, gid, folder)
    print("PASS mixed owners, one-block handoff, late data, dual stack and growing proofs", flush=True)


def fallback(root):
    for v2 in (True, False):
        folder = root / ("retry" if v2 else "fallback")
        with download(folder) as (call, gid, bridge, port, meta), \
                outgoing(bridge, meta, b"\x80", v2=v2) as sock:
            ranges = [take(sock) for _ in range(4)]
            if v2:
                # Clearing a whole choked pipeline must leave the unchoked retry intact.
                sock.sendall(frame(0) + b"".join(frame(16, r) for r in ranges) + frame(1))
                assert [take(sock) for _ in range(4)] == ranges
                sock.sendall(frame(16, ranges[1]))
                assert take(sock) == ranges[1]
                sock.sendall(piece(ranges[0]))
            else:
                sock.sendall(piece(ranges[0]) + frame(0) + frame(1))
                assert [take(sock) for _ in range(3)] == ranges[1:]
            sock.sendall(b"".join(piece(r) for r in ranges[1:]))
            assert packet(sock) == have(0)[4:]
            finish(sock, call, gid, folder)
    print("PASS transient rejection and unchanged v1 choke behavior", flush=True)


def interop(root):
    for backend in ("libtorrent", "native"):
        folder = root / backend
        folder.mkdir()
        src, dest, port = folder / "src", folder / "dest", free_port()
        meta = seed(src)
        first, second = identities(meta)
        with engine(src, "--bt-backend=" + backend, "--check-integrity=true",
                    listen=port) as (seed_call, _), tracker() as (server, url), \
                listener(server) as bridge, engine(dest, "--bt-backend=native",
                                                   "--seed-time=0") as (call, _):
            seed_gid = add(seed_call, meta)
            wait(lambda: seeding(seed_call, seed_gid))
            assert status(seed_call, seed_gid)["btBackend"] == backend
            server.only_hash = identities(meta)[0]
            meta[b"announce"] = url.encode()
            gid = add(call, meta)
            with bridge.accept()[0] as remote, socket.create_connection(("127.0.0.1", port),
                                                                       timeout=8) as local:
                remote.settimeout(8)
                msg = read(remote, 68)
                assert msg[28:48] == first and msg[27] & 0x10, msg
                local.sendall(msg)
                response = read(local, 68)
                assert response[28:48] == second, response
                remote.sendall(response)
                deadline = time.monotonic() + 12
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([local, remote], [], [], 1)
                    if not ready:
                        if status(call, gid, "complete"):
                            break
                        continue
                    source = ready[0]
                    try:
                        data = source.recv(65536)
                        if not data:
                            break
                        (local if source is remote else remote).sendall(data)
                    except (ConnectionResetError, ConnectionAbortedError):
                        break
            result = wait(lambda: status(call, gid, "complete"), 6)
            assert result["btBackend"] == "native" and result["infoHash"] == first.hex(), result
            verify(dest / "a", DATA)
            assert {r[1] for r in server.history} == {first, second}, server.history
            assert server.history[-1][3:] == ("stopped", len(DATA), 0, 0), server.history
            remove(seed_call, seed_gid)
        print("PASS confirmed upgrade from native downloader to", backend, flush=True)


def recovery(root):
    folder, port = root / "recovery", free_port()
    meta = hybrid()
    with tracker() as (server, url), listener(server) as bridge:
        server.only_hash = identities(meta)[0]
        meta[b"announce"] = url.encode()
        with engine(folder, "--bt-backend=native", listen=port) as (call, _):
            gid = add(call, meta)
            with outgoing(bridge, meta, b"\x80") as sock:
                for _ in range(4):
                    sock.sendall(piece(take(sock)))
                assert packet(sock) == have(0)[4:]
                call("pause", gid)
                s = wait(lambda: status(call, gid, "paused"), 6)
                assert int(s["completedLength"]) == PIECE, s
                closed(sock)
                call("saveSession")
        with engine(folder, "--bt-backend=native", listen=port, restore=(gid,)) as (call, _):
            call("unpause", gid)
            with outgoing(bridge, meta, initial=b"\x80") as idle, \
                    incoming(port, meta, "upgrade", initial=b"\x80") as source:
                source.sendall(frame(5, b"\xe0") + frame(1))
                expected = {block(1, off) for off in range(0, PIECE, BLOCK)} | {block(2, 0, 7)}
                while expected:
                    req = take(source)
                    expected.remove(req)
                    source.sendall(piece(req))
                serving(call, gid, len(DATA))
                verify(folder / "a", DATA)
                assert packet(idle) == have(1)[4:]
            with peer(port, meta) as sock:
                proof(sock, layers(DATA), (0, 0, 8, 3))
                unchoke(sock)
                check_block(sock, block(2, 0, 7), DATA[-7:])
            remove(call, gid)
        assert {r[1] for r in server.history} == set(identities(meta))
    print("PASS pause, restart, incoming upgrade and seed handoff", flush=True)


def invalid(root):
    for mode in ("wrong-size", "duplicate", "reserved", "persistent"):
        options = ("--max-download-limit=1K",) if mode == "reserved" else ()
        with download(root / mode, *options) as (call, gid, bridge, port, meta), \
                outgoing(bridge, meta, b"\x80" if options else b"\x20") as sock:
            first = take(sock)
            if mode == "wrong-size":
                sock.sendall(frame(16, block(2, 0, 6)))
            elif mode == "duplicate":
                sock.sendall(frame(0) + frame(16, first) * 2)
            elif mode == "reserved":
                assert first == block(0)
                sock.sendall(frame(16, block(0, BLOCK)))
            else:
                for _ in range(2):
                    sock.sendall(frame(16, first))
                    assert take(sock) == first
                sock.sendall(frame(16, first))
            closed(sock)
            assert status(call, gid)["completedLength"] == "0"
            remove(call, gid)
    print("PASS invalid rejections and bounded retries", flush=True)


def damaged(root):
    folder = root / "changed"
    with download(folder) as (call, gid, bridge, port, meta):
        with outgoing(bridge, meta, b"\x80") as sock:
            for _ in range(4):
                sock.sendall(piece(take(sock)))
            assert packet(sock) == have(0)[4:]
            with (folder / "a").open("r+b") as f:
                f.seek(3 * BLOCK)
                f.write(bytes([DATA[3 * BLOCK] ^ 1]))
            # Corruption outside the requested leaves must also invalidate this proof.
            proof(sock, layers(DATA), (0, 0, 2, 3), reject=True)
            closed(sock)
        with outgoing(bridge, meta, b"\x80") as retry:
            assert status(call, gid)["completedLength"] == "0"
            for _ in range(4):
                retry.sendall(piece(take(retry)))
            assert packet(retry) == have(0)[4:]
            proof(retry, layers(DATA), (0, 0, 2, 3))
            finish(retry, call, gid, folder)
    print("PASS damaged verified range rejects proof and triggers repair", flush=True)


def limits(root):
    with download(root / "limited", "--max-upload-limit=1K") as (call, gid, bridge, port, meta), \
            outgoing(bridge, meta, b"\x80") as sock:
        for _ in range(4):
            sock.sendall(piece(take(sock)))
        assert packet(sock) == have(0)[4:]
        unchoke(sock)
        check_block(sock, block(0), DATA[:BLOCK])
        # The initial burst is spent. Cancellation must wake a paced upload.
        sock.sendall(frame(6, block(0)) + frame(8, block(0)))
        assert packet(sock) == b"\x10" + block(0)
        sock.sendall(frame(6, block(0)) + frame(3))
        assert packet(sock) == b"\x00"
        assert packet(sock) == b"\x10" + block(0)
        proof(sock, layers(DATA), (0, 0, 4, 3))
        unchoke(sock)
        sock.sendall(frame(6, block(0)) + have(1))
        # The upload wait must not block the same connection's download writer.
        assert [take(sock) for _ in range(4)] == [block(1, off) for off in range(0, PIECE, BLOCK)]
        assert int(status(call, gid)["uploadLength"]) == BLOCK
        call("pause", gid)
        wait(lambda: status(call, gid, "paused"), 5)
        closed(sock)
        remove(call, gid)
    print("PASS paced cancellation, single writer and pause", flush=True)


def partial(root):
    folder = root / "partial"
    files = [SMALL, sample(PIECE), sample(PIECE + 7)]
    meta = torrent(files, PIECE, True, tail=True)[0]
    skipped = folder / "root/b"
    skipped.parent.mkdir(parents=True)
    skipped.write_bytes(b"untouched")
    port = free_port()
    with tracker() as (server, url), listener(server) as bridge, \
            engine(folder, "--bt-backend=native", "--seed-time=0", "--allow-overwrite=true",
                   listen=port) as (call, _):
        server.only_hash = identities(meta)[0]
        meta[b"announce"] = url.encode()
        gid = add(call, meta, **{"select-file": "1,3", "index-out": "3=renamed.bin"})
        with outgoing(bridge, meta, b"\xf0") as sock:
            ranges = [take(sock) for _ in range(7)]
            assert ranges == [block(0), block(0, BLOCK)] + [
                block(2, off) for off in range(0, PIECE, BLOCK)] + [block(3)], ranges
            for req in ranges[:-1]:
                index, off, size = struct.unpack("!III", req)
                data = files[index][off:off + size].ljust(size, b"\0")
                sock.sendall(frame(7, req[:8] + data))
            for index in (0, 2):
                assert packet(sock) == have(index)[4:]
            proof(sock, layers(files[1]), (0, 0, 2, 1), reject=True)
            proof(sock, layers(files[2]), (0, 0, 4, 2))
            proof(sock, layers(files[2]), (0, 4, 4, 2), reject=True)
            sock.sendall(frame(7, ranges[-1][:8] + files[2][-7:].ljust(BLOCK, b"\0")))
            s = wait(lambda: status(call, gid, "complete"), 6)
            assert int(s["completedLength"]) == len(SMALL) + len(files[2]), s
            verify(folder / "root/a", SMALL)
            verify(skipped, b"untouched")
            verify(folder / "renamed.bin", files[2])
            assert not (folder / "root/.pad").exists()
    print("PASS file selection, padding, renamed partial files and proof eligibility", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        for case in (transfer, fallback, interop, recovery, invalid, damaged, limits, partial):
            case(Path(tmp))
