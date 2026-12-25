"""Native BEP 9 uploads over loopback during download and seeding."""
from contextlib import ExitStack, contextmanager
import hashlib
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

from BitTorrentTransferTest import ARIA, client, encode, free_port, wait
from BtContinueTest import LOCAL, add, block, closed, hello, peer as file_peer, serving, tracker
from BtMetadataDownloadTest import PAYLOAD, extension, info_bytes, message
from BtMetadataTest import magnet
from BtResumeTest import engine, status
from BtSingleFileTest import BLOCK, frame, read, send_piece

DOWNLOADER = Path(sys.argv[3]).resolve()
REMOTE = 29


def torrent(info, url):
    # No outer fields, including the tracker URL, may be present in a data reply.
    return (b"d8:announce" + encode(url.encode()) + b"7:comment9:outer tag4:info" + info + b"e")


def mapping(number):
    return extension(0, {b"m": {b"ut_metadata": number}})


def expect(sock, packet):
    received = read(sock, len(packet))
    assert received == packet, (received[:90], packet[:90])


def reply(info, index, number=REMOTE):
    return extension(number, {b"msg_type": 1, b"piece": index, b"total_size": len(info)},
                     info[index * BLOCK:(index + 1) * BLOCK])


def negotiate(sock, info, outbound=False, initial=frame(5, b"\x80")):
    greeting = bytearray(hello(hashlib.sha1(info).hexdigest()))
    greeting[25] = 16
    if not outbound:
        sock.sendall(greeting)
    peer = read(sock, 68)
    assert peer[:20] == greeting[:20] and peer[25] & 16 and peer[28:48] == greeting[28:48]
    sock.sendall((bytes(greeting) if outbound else b"") + mapping(REMOTE))
    expect(sock, extension(0, {b"m": {b"ut_metadata": 1}, b"metadata_size": len(info),
                               b"v": b"aria2-next/0.1.0"}))
    expect(sock, initial)


@contextmanager
def peer(port, info, host="127.0.0.1", initial=frame(5, b"\x80")):
    with socket.create_connection((host, port), timeout=8) as sock:
        negotiate(sock, info, initial=initial)
        yield sock


@contextmanager
def seed(folder, info, *flags, **options):
    folder.mkdir()
    (folder / "sample").write_bytes(PAYLOAD)
    with tracker() as (server, url):
        port = server.seed_port
        with engine(folder, *LOCAL, *flags, listen=port) as (call, _):
            gid = add(call, torrent(info, url), **options)
            serving(call, gid, len(PAYLOAD))
            yield port, call, gid, url
        rows = [row for row in server.history if row[0] == port]
        assert rows[-1][3] == "stopped" and not any(row[-1] for row in rows), rows
    assert (folder / "sample").read_bytes() == PAYLOAD


def interop(root):
    info = info_bytes(2 * BLOCK + 3)
    digest = hashlib.sha1(info).hexdigest()
    out = root / "consumer"
    out.mkdir()
    with seed(root / "seed", info, **{"seed-ratio": "1"}) as (port, call, gid, url):
        proc = subprocess.run([DOWNLOADER, "--run_test=localMetadata", "--", digest, "4",
                               "10000000", "6000", "0", f"4:{port}"], cwd=out,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=18)
        expected = b"d4:info" + info + b"e"
        assert proc.returncode == 0 and not list(out.iterdir()), proc.stdout
        assert f"TORRENT {len(expected)} {hashlib.sha256(expected).hexdigest()}".encode() in proc.stdout, proc.stdout
        if sys.argv[2] != "local":
            result = subprocess.run(client(ARIA, "--quiet=true", "--stop=20",
                                           "--bt-metadata-only=true", "--bt-save-metadata=true",
                                           magnet(digest, url)), cwd=out, timeout=30)
            saved = out / (digest + ".torrent")
            assert result.returncode == 0 and list(out.iterdir()) == [saved]
            assert saved.read_bytes().count(info) == 1
            print("PASS aria2c metadata only", digest, flush=True)
        serving(call, gid, len(PAYLOAD))
        assert int(call("tellStatus", gid)["uploadLength"]) == 0
    print("PASS native downloader, exact info, ratio and tracker counters", flush=True)


def protocol(root):
    info = info_bytes(BLOCK + 1)[:-1] + b"7:privatei1ee"
    with seed(root / "private", info) as (port, call, gid, _):
        with peer(port, info, "::1") as sock:
            # No INTERESTED or unchoke. Request the short tail first. Use different
            # local and remote IDs, an unknown message and a file CANCEL.
            sock.sendall(extension(1, {b"msg_type": 99}) + message(0, 0, REMOTE)
                         + message(0, 1) + frame(3) + message(0, 0)
                         + frame(8, struct.pack("!III", 0, 0, BLOCK)))
            expect(sock, reply(info, 1) + reply(info, 0))
            sock.sendall(mapping(7) + message(0, 2) + message(0, 0xffffffff))
            expect(sock, message(2, 2, 7) + message(2, 0xffffffff, 7))
            sock.sendall(message(0, 0) + message(0, 1) + message(0, 0))
            expect(sock, reply(info, 0, 7) + reply(info, 1, 7) + message(2, 0, 7))
        with peer(port, info) as bad:
            bad.sendall(extension(1, {b"msg_type": 0, b"piece": -1}))
            closed(bad)
        with peer(port, info) as fresh:
            fresh.sendall(message(0, 0))
            expect(fresh, reply(info, 0))
        assert int(call("tellStatus", gid)["uploadLength"]) == 0
    print("PASS private IPv6, IDs, invalid and excess requests, fresh IPv4", flush=True)


def partial(root):
    folder = root / "partial"
    folder.mkdir()
    (folder / "chosen.bin").write_bytes(PAYLOAD)
    info = encode({b"name": b"parts", b"piece length": BLOCK,
                   b"pieces": hashlib.sha1(bytes(BLOCK)).digest() + hashlib.sha1(PAYLOAD).digest(),
                   b"files": [{b"length": BLOCK, b"path": [b"absent"]},
                              {b"length": len(PAYLOAD), b"path": [b"original"]}]})
    with tracker() as (server, url), engine(folder, *LOCAL, listen=server.seed_port) as (call, _):
        gid = add(call, torrent(info, url), **{"select-file": "2", "index-out": "2=chosen.bin"})
        serving(call, gid, len(PAYLOAD))
        with peer(server.seed_port, info, initial=frame(5, b"\x40")) as sock:
            sock.sendall(message(0, 0))
            expect(sock, reply(info, 0))
        assert not (folder / "parts").exists()
        assert int(call("tellStatus", gid)["uploadLength"]) == 0
    print("PASS selection and rename preserve the full original info", flush=True)


def downloading(root):
    folder = root / "downloading"
    info = info_bytes(2 * BLOCK + 7)
    with socket.socket() as origin, tracker() as (server, url):
        origin.bind(("127.0.0.1", 0))
        origin.listen()
        origin.settimeout(12)
        server.seed_port = origin.getsockname()[1]
        port = free_port()
        with engine(folder, "--bt-backend=native", listen=port) as (call, _):
            gid = add(call, torrent(info, url))
            with origin.accept()[0] as sock:
                sock.settimeout(10)
                negotiate(sock, info, outbound=True, initial=frame(2))
                sock.sendall(message(0, 1))
                expect(sock, reply(info, 1))
                with peer(port, info, "::1", initial=frame(2)) as inbound:
                    inbound.sendall(message(0, 2))
                    expect(inbound, reply(info, 2))
                # The remote endpoint supplies content while asking for metadata.
                sock.sendall(frame(5, b"\x80") + frame(1))
                expect(sock, frame(6, struct.pack("!III", 0, 0, len(PAYLOAD))))
                sock.sendall(message(0, 0))
                expect(sock, reply(info, 0))
                state = call("tellStatus", gid)
                assert int(state["completedLength"]) == int(state["uploadLength"]) == 0, state
                send_piece(sock, 0, 0, PAYLOAD)
                serving(call, gid, len(PAYLOAD))
            with peer(port, info) as new:
                new.sendall(message(0, 2))
                expect(new, reply(info, 2))
            assert int(call("tellStatus", gid)["uploadLength"]) == 0
        assert (folder / "sample").read_bytes() == PAYLOAD
        assert server.history[-1][3:] == ("stopped", len(PAYLOAD), 0, 0), server.history
    print("PASS inbound and outbound metadata before any file data, handoff to seed", flush=True)


def shared_budget(root):
    folder = root / "shared"
    folder.mkdir()

    def large_piece(name):
        (folder / name).write_bytes(PAYLOAD)
        return encode({b"name": name.encode(), b"length": len(PAYLOAD),
                       b"piece length": 16 * 1024 * 1024,
                       b"pieces": hashlib.sha1(PAYLOAD).digest()})

    first, second = large_piece("first"), large_piece("second")
    with tracker() as (server, url), engine(folder, *LOCAL, listen=server.seed_port) as (call, _):
        port = server.seed_port
        a, b = add(call, torrent(first, url)), add(call, torrent(second, url))
        for gid in (a, b):
            serving(call, gid, len(PAYLOAD))
        # Four unchoked peers reserve the entire 64 MiB content window.
        with ExitStack() as stack:
            for _ in range(4):
                stack.enter_context(file_peer(port, hashlib.sha1(first).hexdigest()))
            with peer(port, second) as sock:
                sock.sendall(message(0, 0))
                expect(sock, reply(second, 0))
                assert int(call("tellStatus", b)["uploadLength"]) == 0
        wait(lambda: not call("getPeers", a))
        with file_peer(port, hashlib.sha1(second).hexdigest()) as sock:
            block(sock, PAYLOAD)
        wait(lambda: int(call("tellStatus", b)["uploadLength"]) == len(PAYLOAD))
    print("PASS metadata at full content budget, subsequent file upload", flush=True)


def limits(root):
    info = info_bytes(3 * BLOCK)
    with seed(root / "global", info, "--max-overall-upload-limit=1") as (port, call, gid, _):
        with peer(port, info) as a, peer(port, info, "::1") as b:
            a.sendall(message(0, 0))
            expect(a, reply(info, 0))
            # The other peer shares this bucket. Withdraw its pending reply, then
            # confirm the new mapping with a reject before restoring the rate.
            b.sendall(message(0, 1))
            assert not select.select([b], [], [], .25)[0]
            b.sendall(mapping(0) + mapping(17) + message(0, 9))
            expect(b, message(2, 9, 17))
            b.sendall(message(0, 2) + mapping(27))
            assert not select.select([b], [], [], .25)[0]
            call("changeGlobalOption", {"max-overall-upload-limit": "0"})
            expect(b, reply(info, 2, 27))
            assert int(call("tellStatus", gid)["uploadLength"]) == 0

    with seed(root / "task", info, **{"max-upload-limit": "16K"}) as (port, call, gid, _):
        with peer(port, info) as sock:
            start = time.monotonic()
            sock.sendall(b"".join(message(0, i) for i in range(3)))
            for i in range(3):
                expect(sock, reply(info, i))
            assert time.monotonic() - start >= 1.5
            assert int(call("tellStatus", gid)["uploadLength"]) == 0

    with seed(root / "blocked", info, **{"max-upload-limit": "1"}) as (port, call, gid, _):
        with peer(port, info) as flood:
            flood.sendall(message(0, 0))
            expect(flood, reply(info, 0))
            flood.sendall(message(0, 1) * 65)
            closed(flood)
        with peer(port, info) as slow:
            slow.sendall(message(0, 1))
            assert not select.select([slow], [], [], .25)[0]
            call("pause", gid)
            paused = wait(lambda: status(call, gid, "paused"), 8)
            assert int(paused["uploadLength"]) == 0
            closed(slow)
        call("unpause", gid)
        serving(call, gid, len(PAYLOAD))
        with peer(port, info) as slow:
            slow.sendall(message(0, 0))
            expect(slow, reply(info, 0))
            slow.sendall(message(0, 1))
            assert not select.select([slow], [], [], .25)[0]
            call("remove", gid)
            wait(lambda: status(call, gid, "removed"), 8)
            closed(slow)
    print("PASS global and task limits, remap, withdraw, overflow, pause and remove", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("These interop fixtures require Python assertions")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        interop(root)
        protocol(root)
        partial(root)
        downloading(root)
        shared_budget(root)
        limits(root)
