"""Bidirectional native v1 transfers. The tracker has no complete source."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import hashlib
import socket
import struct
import subprocess
import sys
import tempfile
import time

from BitTorrentTransferTest import ARIA, BODY, DATA, TAIL, client, free_port, stop, torrent, wait
from BtBackendTest import encode, many_info, source
from BtContinueTest import (LOCAL, NATIVE, add, block, closed, engine, frame, hello, peer, read, serving,
                            status, tracker, verify)
from BtSingleFileTest import BLOCK, metadata, send_piece


def partial(parity):
    data = bytearray(BODY)
    for i in range(1 - parity, 8, 2):
        data[i * BLOCK] ^= 1
    return bytes(data)


def pair(root):
    # Only B receives an endpoint. A has an empty reply and a 120 s announce interval.
    with tracker() as (server, url):
        raw, digest = torrent("bundle", BODY, url, True)
        ports = [server.seed_port, free_port()]
        folders = [root / "even", root / "odd"]
        for i, folder in enumerate(folders):
            (folder / "bundle/sub").mkdir(parents=True)
            data = partial(i)
            (folder / "bundle/first.dat").write_bytes(data[:len(DATA)])
            (folder / "bundle/sub/tail.dat").write_bytes(data[len(DATA):])
        with engine(folders[0], *LOCAL, "--seed-time=0", listen=ports[0]) as (a, _), \
                engine(folders[1], *LOCAL, "--seed-time=0", listen=ports[1]) as (b, _):
            x = add(a, raw)
            assert server.ready.wait(8)
            assert int(a("tellStatus", x)["completedLength"]) == 4 * BLOCK
            y = add(b, raw)
            for i, (call, gid) in enumerate(((a, x), (b, y))):
                final = wait(lambda: status(call, gid, "complete"), 12)
                up = 4 * BLOCK if i == 0 else len(BODY) - 4 * BLOCK
                down = len(BODY) - up
                assert final["btBackend"] == "native" and int(final["uploadLength"]) == up, final
                assert int(final["completedLength"]) == len(BODY)
                history = [r for r in server.history if r[0] == ports[i]]
                assert {r[1] for r in history} == {bytes.fromhex(digest)}
                assert len({r[2] for r in history}) == 1
                assert [r[3:] for r in history] == [
                    ("started", 0, down, 0), ("completed", down, 0, up),
                    ("stopped", down, 0, up)], history
                verify(folders[i] / "bundle/first.dat", DATA)
                verify(folders[i] / "bundle/sub/tail.dat", TAIL)
                print("pair", i, "downloaded", down, "uploaded", up, flush=True)


def message(sock):
    n = int.from_bytes(read(sock, 4), "big")
    assert 1 <= n <= BLOCK + 9, n
    return read(sock, n)


def req(i, code=6):
    return frame(code, struct.pack("!III", i, 0, min(BLOCK, len(BODY) - i * BLOCK)))


def piece(i):
    return b"\x07" + struct.pack("!II", i, 0) + BODY[i * BLOCK:(i + 1) * BLOCK]


def have(i):
    return b"\x04" + struct.pack("!I", i)


@contextmanager
def connect(port, digest, bits=0xaa, host="127.0.0.1", remote=0x55, identity=88):
    with socket.create_connection((host, port), timeout=6) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(hello(digest)[:-20] + bytes((identity,)) * 20)
        assert read(sock, 68)[28:48] == bytes.fromhex(digest)
        assert message(sock) == bytes((5, bits))
        assert message(sock) == b"\x02"
        sock.sendall(frame(5, bytes((remote,))) + frame(2))
        assert message(sock) == b"\x01"
        yield sock


def duplex(root):
    folder = root / "duplex"
    with tracker() as (server, url), engine(folder, *LOCAL, listen=server.seed_port) as (call, _):
        raw, digest = torrent("data", BODY, url)
        file = folder / "data"
        file.write_bytes(partial(0))
        gid = add(call, raw)
        assert server.ready.wait(8)
        with connect(server.seed_port, digest, host="::1") as sock:
            peer, = call("getPeers", gid)
            assert peer["ip"] == "::1" and peer["amChoking"] == "false", peer
            # A missing piece cannot be served, even if an old file has that range.
            sock.sendall(req(1) + req(0))
            assert message(sock) == piece(0)
            sock.sendall(frame(1))
            assert [message(sock) for _ in range(4)] == [req(i)[4:] for i in (1, 3, 5, 7)]
            send_piece(sock, 3, 0, BODY[3 * BLOCK:4 * BLOCK])
            send_piece(sock, 1, 0, bytes(BLOCK))
            assert message(sock) == req(1)[4:]
            # Neither the corrupt piece nor the buffered out-of-order piece is available.
            sock.sendall(req(3) + req(1) + req(2))
            assert message(sock) == piece(2)
            send_piece(sock, 1, 0, BODY[BLOCK:2 * BLOCK])
            assert message(sock) == have(1)
            assert message(sock) == have(3)
            sock.sendall(req(3))
            assert message(sock) == piece(3)
            for i in (5, 7):
                send_piece(sock, i, 0, BODY[i * BLOCK:(i + 1) * BLOCK])
                assert message(sock) == have(i)
            closed(sock)
        serving(call, gid, len(BODY))
        assert int(call("tellStatus", gid)["uploadLength"]) == 3 * BLOCK
        verify(file, BODY)
        call("remove", gid)
        wait(lambda: status(call, gid, "removed"))
        assert [r[3:] for r in server.history] == [
            ("started", 0, len(BODY) - 4 * BLOCK, 0),
            ("completed", len(BODY) - 3 * BLOCK, 0, 3 * BLOCK),
            ("stopped", len(BODY) - 3 * BLOCK, 0, 3 * BLOCK)], server.history
        print("IPv6, withheld pieces, bad data retry, HAVE and tracker handoff", flush=True)


def selected(root):
    folder = root / "selected"
    with tracker() as (server, url), engine(folder, *LOCAL, "--seed-time=0", "--bt-max-peers=4",
                                           listen=server.seed_port) as (call, _):
        raw, digest = torrent("bundle", BODY, url, True)
        # Even an intact unselected file is not part of the native upload source.
        first = folder / "bundle/first.dat"
        first.parent.mkdir()
        first.write_bytes(DATA)
        stamp = first.stat().st_mtime_ns
        out = folder / "chosen.bin"
        out.write_bytes(bytes(BLOCK - len(DATA)) + BODY[BLOCK:2 * BLOCK])
        gid = add(call, raw, **{"select-file": "2", "index-out": "2=chosen.bin"})
        assert server.ready.wait(8)
        with connect(server.seed_port, digest, bits=0x40, remote=0xbf) as sock:
            sock.sendall(frame(1))
            missing = (0, 2, 3, 4, 5, 6, 7)
            assert [message(sock) for _ in missing] == [req(i)[4:] for i in missing]
            # Corrupt only the skipped part. The entire piece must still pass its hash.
            send_piece(sock, 0, 0, bytes(len(DATA)) + BODY[len(DATA):BLOCK])
            assert message(sock) == req(0)[4:]
            assert int(call("tellStatus", gid)["completedLength"]) == BLOCK
            send_piece(sock, 0, 0, BODY[:BLOCK])
            wait(lambda: int(call("tellStatus", gid)["completedLength"]) == 2 * BLOCK - len(DATA))
            # No HAVE for the boundary and no upload of any range from that piece.
            sock.sendall(req(0) + req(1))
            assert message(sock) == piece(1)
            for i in missing[1:]:
                send_piece(sock, i, 0, BODY[i * BLOCK:(i + 1) * BLOCK])
                assert message(sock) == have(i)
            closed(sock)
        final = wait(lambda: status(call, gid, "complete"))
        assert final["btBackend"] == "native" and final["seeder"] == "false", final
        assert int(final["uploadLength"]) == BLOCK and int(final["completedLength"]) == len(TAIL)
        assert [r[3:] for r in server.history] == [
            ("started", 0, len(BODY) - BLOCK, 0),
            ("stopped", len(BODY), BLOCK, BLOCK)], server.history
        verify(out, TAIL)
        verify(first, DATA)
        assert first.stat().st_mtime_ns == stamp
        print("selected upload bitmap, withheld boundary, full hash retry and tracker left", flush=True)


def padded_exchange(root, continuing=False):
    folder = root / ("padded-handoff" if continuing else "padded-exchange")
    limit = "--seed-time=1" if continuing else "--seed-time=0"
    with tracker() as (server, url), engine(folder, *LOCAL, limit,
                                           listen=server.seed_port) as (call, _):
        data, info = many_info([b"abc", 2, b"x" * (BLOCK - 5), BLOCK, BLOCK - 4,
                                b"last", b"y" * BLOCK])
        raw = encode({b"announce": url.encode(), b"info": info})
        base = folder / "many"
        base.mkdir()
        (base / "5").write_bytes(b"last")
        gid = add(call, raw, **{"select-file": "2-4"})
        assert server.ready.wait(8)
        digest = call("tellStatus", gid)["infoHash"]
        # The local bitmap covers one virtual piece and one reconstructed piece.
        with connect(server.seed_port, digest, bits=0x60, remote=0x90) as sock:
            sock.sendall(frame(1))
            assert [message(sock), message(sock)] == [req(i)[4:] for i in (0, 3)]
            send_piece(sock, 0, 0, data[:BLOCK])
            wait(lambda: int(status(call, gid)["completedLength"]) == BLOCK - 1)
            # No HAVE or upload for the shared piece that lost real bytes.
            sock.sendall(req(0) + req(1) + req(2))
            for i in (1, 2):
                assert message(sock) == frame(7, struct.pack("!II", i, 0) +
                                              data[i * BLOCK:(i + 1) * BLOCK])[4:]
            send_piece(sock, 3, 0, data[3 * BLOCK:])
            assert message(sock) == have(3)
            closed(sock)
        uploaded = 2 * BLOCK
        if continuing:
            serving(call, gid, 2 * BLOCK - 1)
            # The new connection sees the same withheld boundary, the two
            # reconstructed pieces and the last piece written before handoff.
            with peer(server.seed_port, digest, bits=b"\x70") as sock:
                sock.sendall(req(0))
                for i in (2, 1, 3):
                    block(sock, data, i)
                    uploaded += BLOCK
            call("remove", gid)
        final = wait(lambda: status(call, gid, "removed" if continuing else "complete"))
        assert int(final["completedLength"]) == 2 * BLOCK - 1
        assert int(final["uploadLength"]) == uploaded
        assert len({r[2] for r in server.history}) == 1
        assert [r[3:] for r in server.history] == [
            ("started", 0, 2 * BLOCK, 0), ("stopped", 2 * BLOCK, BLOCK, uploaded)], server.history
        verify(base / "2", b"x" * (BLOCK - 5))
        verify(base / "6", b"y" * BLOCK)
        assert not (base / "0").exists() and not (base / ".pad").exists()
    print("padded partial bitmap, reconstructed uploads and withheld shared piece", flush=True)


def padded_handoff(root):
    padded_exchange(root, continuing=True)
    print("partial handoff retained peer ID, uploaded bytes, bitmap and left", flush=True)


def padded_seed(root):
    folder = root / "padded-seed"
    port = free_port()
    with source(folder) as job:
        # A single real file named like a pad is still content without attr=p.
        data, info = many_info([BLOCK + 3, DATA, BLOCK - len(DATA) - 3, 13])
        info[b"files"][1][b"path"] = [b".pad", b"ordinary"]
        job.data, job.size, job.count = data, BLOCK, 3
        job.digest = hashlib.sha1(encode(info)).digest()
        raw = encode({b"info": info, b"announce": job.url.encode()})
        target = folder / "many/.pad/ordinary"
        with engine(folder, NATIVE, listen=port) as (call, _):
            gid = add(call, raw)
            serving(call, gid, len(DATA))
            assert job.seeds[0].requests == [(1, 0)]
            verify(target, DATA)
            assert list(target.parent.iterdir()) == [target]
            with peer(port, job.digest.hex()) as sock:
                for i in (2, 1, 0):
                    block(sock, data, i)
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"))
        with engine(folder, NATIVE, listen=port, restore=(gid,)) as (call, _):
            paused = status(call, gid, "paused")
            assert int(paused["completedLength"]) == len(DATA)
            assert int(call("getFiles", gid)[0]["completedLength"]) == len(DATA)
            assert call("changeOption", gid, {"seed-time": "1"}) == "OK"
            call("unpause", gid)
            serving(call, gid, len(DATA))
            with peer(port, job.digest.hex()) as sock:
                block(sock, data, 1)
            assert job.seeds[0].requests == [(1, 0)]
            verify(target, DATA)
    print("padded single visible file, seed readback, pause and restart", flush=True)


def limits(root):
    folder = root / "limits"
    with tracker() as (server, url):
        raw, digest = torrent("data", BODY, url)
        port = server.seed_port
        with engine(folder, *LOCAL, "--seed-time=0", "--max-bt-upload-limit=1",
                    "--max-overall-upload-limit=64K", listen=port) as (call, _):
            (folder / "data").write_bytes(partial(0))
            gid = add(call, raw, **{"max-upload-limit": "32K"})
            assert server.ready.wait(8)
            with connect(port, digest) as sock:
                sock.sendall(req(0))
                assert message(sock) == piece(0)
                # Upload 2 cannot get credit. Download requests and HAVE still flow.
                sock.sendall(req(2) + frame(1))
                assert [message(sock) for _ in range(4)] == [req(i)[4:] for i in (1, 3, 5, 7)]
                send_piece(sock, 1, 0, BODY[BLOCK:2 * BLOCK])
                assert message(sock) == have(1)
                wait(lambda: int(call("getPeers", gid)[0]["uploadSpeed"]) > 0, 5)
                assert int(call("tellStatus", gid)["uploadLength"]) == BLOCK
                # The choke response is a barrier for the preceding CANCEL.
                sock.sendall(req(2, 8) + frame(3))
                assert message(sock) == b"\x00"
                call("changeGlobalOption", {"max-bt-upload-limit": "0"})
                sock.sendall(frame(2))
                assert message(sock) == b"\x01"
                start = time.monotonic()
                for i in (4, 6, 0, 1):
                    sock.sendall(req(i))
                    assert message(sock) == piece(i)
                assert time.monotonic() - start > 1.2
                call("pause", gid)
                paused = wait(lambda: status(call, gid, "paused"))
                assert int(paused["uploadLength"]) == 5 * BLOCK
                closed(sock)
        assert server.history[-1][3:] == ("stopped", BLOCK, len(BODY) - 5 * BLOCK, 5 * BLOCK)
        server.ready.clear()
        with engine(folder, *LOCAL, listen=port, restore=(gid,)) as (call, _):
            assert int(call("tellStatus", gid)["uploadLength"]) == 5 * BLOCK
            call("unpause", gid)
            assert server.ready.wait(8)
            with connect(port, digest, bits=0xea) as sock:
                sock.sendall(req(1))
                assert message(sock) == piece(1)
                wait(lambda: int(call("tellStatus", gid)["uploadLength"]) == 6 * BLOCK)
                call("remove", gid)
                wait(lambda: status(call, gid, "removed"))
                closed(sock)
        assert [r[3:] for r in server.history[-2:]] == [
            ("started", 0, len(BODY) - 5 * BLOCK, 0), ("stopped", 0, len(BODY) - 5 * BLOCK, BLOCK)]
        print("upload wait, cancellation, task cap and restart counters", flush=True)


def changed(root):
    folder = root / "changed"
    with tracker() as (server, url), engine(folder, *LOCAL, "--seed-time=0",
                                          listen=server.seed_port) as (call, _):
        raw, digest = torrent("data", BODY, url)
        file = folder / "data"
        file.write_bytes(partial(0))
        gid = add(call, raw)
        assert server.ready.wait(8)
        with connect(server.seed_port, digest) as sock:
            with file.open("r+b") as f:
                f.seek(2 * BLOCK)
                f.write(b"\x00")
            sock.sendall(req(2))
            closed(sock)
        wait(lambda: int(call("tellStatus", gid)["completedLength"]) == 3 * BLOCK)
        assert call("tellStatus", gid)["uploadLength"] == "0"
        # The new bitfield must withdraw the stale piece. Restore it via the wire.
        with connect(server.seed_port, digest, bits=0x8a) as sock:
            sock.sendall(frame(4, struct.pack("!I", 2)) + frame(1))
            missing = (1, 2, 3, 5, 7)
            assert [message(sock) for _ in missing] == [req(i)[4:] for i in missing]
            for i in missing:
                send_piece(sock, i, 0, BODY[i * BLOCK:(i + 1) * BLOCK])
                assert message(sock) == have(i)
        wait(lambda: status(call, gid, "complete"))
        verify(file, BODY)
        assert server.history[-1][3:] == ("stopped", len(BODY) - 3 * BLOCK, 0, 0)
        print("changed piece withdrawn and rechecked before reconnect", flush=True)


def pipeline(root):
    # A 2 MiB piece has 128 blocks. After G2's first eight samples the other
    # native endpoint can still only buffer 64 requests, including its active one.
    size = 128 * BLOCK
    data = (BODY * (2 * size // len(BODY) + 1))[:2 * size]
    folder = root / "pipeline"
    with tracker() as (server, url), engine(folder, *LOCAL, "--seed-time=0", "--bt-max-peers=4",
                                           listen=server.seed_port) as (call, _):
        digest = metadata(folder, data, size, url).hex()
        (folder / "source.bin").write_bytes(data[:size])
        gid = add(call, (folder / "test.torrent").read_bytes())
        assert server.ready.wait(8)
        with connect(server.seed_port, digest, bits=0x80, remote=0x40) as sock:
            sock.sendall(frame(1))
            for i in range(8):
                assert message(sock) == frame(6, struct.pack("!III", 1, i * BLOCK, BLOCK))[4:]
                pos = size + i * BLOCK
                send_piece(sock, 1, i * BLOCK, data[pos:pos + BLOCK])
            for i in range(8, 72):
                assert message(sock) == frame(6, struct.pack("!III", 1, i * BLOCK, BLOCK))[4:]
            sock.sendall(req(0))
            assert message(sock) == b"\x07" + bytes(8) + data[:BLOCK]
            for i in range(8, 72):
                pos = size + i * BLOCK
                send_piece(sock, 1, i * BLOCK, data[pos:pos + BLOCK])
            # G2 refills on its low watermark. Reply as new requests arrive.
            for i in range(72, 128):
                assert message(sock) == frame(6, struct.pack("!III", 1, i * BLOCK, BLOCK))[4:]
                pos = size + i * BLOCK
                send_piece(sock, 1, i * BLOCK, data[pos:pos + BLOCK])
            assert message(sock) == have(1)
        wait(lambda: status(call, gid, "complete"))
        verify(folder / "source.bin", data)
        print("128-block piece, bounded requests and simultaneous upload", flush=True)


def legacy(root):
    # The optional download listener must yield a single port to a later libtorrent
    # task. An existing duplex connection continues to carry requests both ways.
    folder = root / "legacy"
    with tracker() as (server, url), engine(folder, *LOCAL, listen=server.seed_port) as (call, _):
        raw, digest = torrent("partial", BODY, url)
        (folder / "partial").write_bytes(partial(0))
        (folder / "seed").write_bytes(BODY)
        gid = add(call, raw, **{"seed-time": "0"})
        assert server.ready.wait(8)
        with connect(server.seed_port, digest) as sock:
            other = add(call, torrent("seed", BODY, url)[0], **{"bt-backend": "libtorrent"})
            wait(lambda: (s := status(call, other)) and s["seeder"] == "true")
            assert call("tellStatus", other)["btBackend"] == "libtorrent"
            sock.sendall(req(0))
            assert message(sock) == piece(0)
            sock.sendall(frame(1))
            for i in (1, 3, 5, 7):
                assert message(sock) == req(i)[4:]
            for i in (1, 3, 5, 7):
                send_piece(sock, i, 0, BODY[i * BLOCK:(i + 1) * BLOCK])
                assert message(sock) == have(i)
            assert wait(lambda: status(call, gid, "complete"))["btBackend"] == "native"
            verify(folder / "partial", BODY)
            call("remove", other)
            wait(lambda: status(call, other, "removed"))
        print("native first, shared single port released without losing the peer", flush=True)


def reference(root):
    if sys.argv[2] == "local":
        return
    folder = root / "reference"
    consumer = folder / "consumer"
    consumer.mkdir(parents=True)
    with tracker() as (server, url), engine(folder, *LOCAL, "--seed-time=0", "--bt-max-peers=4",
                                           listen=server.seed_port) as (call, _):
        raw, _ = torrent("sample", BODY, url)
        (folder / "sample").write_bytes(partial(0))
        gid = add(call, raw)
        assert server.ready.wait(8)
        path = folder / "sample.torrent"
        path.write_bytes(raw)
        proc = subprocess.Popen(client(ARIA, "--disk-cache=0", "--quiet=true", "-T", path),
                                cwd=consumer)
        try:
            wait(lambda: int(status(call, gid)["uploadLength"]) == 4 * BLOCK, 20)
            assert int(status(call, gid)["completedLength"]) == 4 * BLOCK
            wait(lambda: (consumer / "sample").exists() and all(
                (consumer / "sample").read_bytes()[i * BLOCK:(i + 1) * BLOCK] ==
                BODY[i * BLOCK:(i + 1) * BLOCK] for i in (0, 2, 4, 6)), 6)
            assert proc.poll() is None
        finally:
            stop(proc)
        call("remove", gid)
        wait(lambda: status(call, gid, "removed"))
        print("reference aria2c fetched only the four verified pieces", flush=True)


def peers(root):
    folder = root / "peers"
    with tracker() as (server, url), engine(folder, *LOCAL, "--seed-time=0", "--bt-max-peers=4",
                                           listen=server.seed_port) as (call, _):
        raw, digest = torrent("partial", BODY, url)
        (folder / "partial").write_bytes(partial(0))
        gid = add(call, raw, **{"max-download-limit": "1"})
        assert server.ready.wait(8)
        with ExitStack() as stack:
            sockets = [stack.enter_context(connect(server.seed_port, digest, identity=i))
                       for i in range(1, 5)]
            wait(lambda: len(call("getPeers", gid)) == 4)
            with socket.create_connection(("127.0.0.1", server.seed_port), timeout=5) as extra:
                extra.sendall(hello(digest))
                closed(extra)
            sock = sockets[0]
            # A full replacement bitfield is allowed to add bits but not remove them.
            sock.sendall(frame(5, b"\x57") + frame(5, b"\x5f") + frame(1))
            assert message(sock) == req(1)[4:]
            sock.sendall(req(0))
            assert message(sock) == piece(0)
            sock.sendall(frame(5, b"\x55"))
            closed(sock)
            wait(lambda: len(call("getPeers", gid)) == 3)
            with connect(server.seed_port, digest, identity=5) as replacement:
                replacement.sendall(req(2))
                assert message(replacement) == piece(2)
                call("remove", gid)
                wait(lambda: status(call, gid, "removed"))
                closed(replacement)
        assert server.history[-1][3:] == ("stopped", 0, len(BODY) - 4 * BLOCK, 2 * BLOCK)
        print("four peer slots, updated bitfields, pacing and slot reuse", flush=True)


def windows(root):
    # A's limiter delays requests in later windows beyond B's last received block.
    # Both clients stop at completion and there is no full seeder to reconnect to.
    data = (BODY * 10)[:65 * BLOCK - 7]
    with tracker() as (server, url):
        raw, _ = torrent("windows", data, url)
        first, second = root / "slow", root / "fast"
        for parity, folder in enumerate((first, second)):
            folder.mkdir()
            buf = bytearray(data)
            for i in range(1 - parity, 65, 2):
                buf[i * BLOCK] ^= 1
            (folder / "windows").write_bytes(buf)
        with engine(first, *LOCAL, "--seed-time=0", "--max-download-limit=1M",
                    listen=server.seed_port) as (a, _), \
                engine(second, *LOCAL, "--seed-time=0") as (b, _):
            x = add(a, raw)
            assert server.ready.wait(8)
            y = add(b, raw)
            for call, gid, folder, up in ((a, x, first, 33 * BLOCK - 7),
                                         (b, y, second, 32 * BLOCK)):
                final = wait(lambda: status(call, gid, "complete"), 10)
                assert final["btBackend"] == "native" and int(final["uploadLength"]) == up, final
                verify(folder / "windows", data)
            assert sorted(r[3] for r in server.history) == [
                "completed", "completed", "started", "started", "stopped", "stopped"]
        print("65 pieces, unequal download rates, short tail and no complete source", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        for case in (pair, windows, peers, legacy, reference, pipeline, limits, changed, duplex, selected,
                     padded_exchange, padded_handoff, padded_seed):
            if not sys.argv[3:] or case.__name__ in sys.argv[3:]:
                case(Path(tmp))
