"""Exercise production hybrid seeding on loopback with both peer identities."""
from contextlib import ExitStack, contextmanager
import hashlib
from pathlib import Path
import select
import socket
import struct
import tempfile
import time

from BtHybridTest import (BLOCK, DATA, PIECE, SMALL, TRACKER, add, encode, engine, frame,
                          free_port, hello, hybrid, origin, read, remove, sample, serving, sha, status,
                          torrent, tracker, verify, wait)
from BtV2HashResponderTest import layers, request

SEED = ("--bt-backend=native", "--check-integrity=true")


def identities(meta):
    raw = encode(meta[b"info"])
    return hashlib.sha1(raw).digest(), sha(raw)[:20]


def packet(sock):
    n = int.from_bytes(read(sock, 4), "big")
    assert 0 < n <= 65536, n
    return read(sock, n)


@contextmanager
def peer(port, meta, mode="direct", bits=b"\xe0", host="127.0.0.1"):
    first, second = identities(meta)
    with socket.create_connection((host, port), timeout=8) as sock:
        msg = bytearray(hello((second if mode == "direct" else first).hex()))
        if mode == "upgrade":
            msg[27] |= 0x10
        msg[-20:] = bytes([ord(mode[0])]) * 20
        sock.sendall(msg)
        reply = read(sock, 68)
        assert reply[28:48] == (first if mode == "v1" else second), (mode, reply)
        assert packet(sock) == b"\x05" + bits
        yield sock


def unchoke(sock):
    sock.sendall(frame(2))
    assert packet(sock) == b"\x01"


def block(index, offset=0, length=BLOCK):
    return struct.pack("!III", index, offset, length)


def check_block(sock, req, expected):
    sock.sendall(frame(6, req))
    assert packet(sock) == b"\x07" + req[:8] + expected


def proof(sock, tree, fields, reject=False):
    req = request(tree, fields)
    sock.sendall(frame(21, req))
    reply = packet(sock)
    if reject:
        assert reply == b"\x17" + req, reply[:49]
        return
    base, index, count, depth = fields
    data = tree[base][index:index + count]
    for step in range(count.bit_length() - 1, depth + 1):
        data.append(tree[base + step][(index >> step) ^ 1])
    assert reply == b"\x16" + req + b"".join(data), reply[:49]


def closed(sock):
    try:
        assert not sock.recv(1)
    except (ConnectionResetError, ConnectionAbortedError):
        pass


def seed(folder, data=DATA):
    folder.mkdir()
    (folder / "a").write_bytes(data)
    meta = hybrid(data)
    meta[b"announce"] = TRACKER.encode()
    return meta


def coexist(root):
    folder, port = root / "coexist", free_port()
    meta = seed(folder)
    tree = layers(DATA)
    with tracker() as (server, url), engine(folder, *SEED, "--bt-max-peers=3",
                                            listen=port) as (call, _):
        server.seed_port = port
        meta[b"announce"] = url.encode()
        gid = add(call, meta)
        serving(call, gid, len(DATA))
        with peer(port, meta, "v1") as old, peer(port, meta, "upgrade") as upgraded, \
                peer(port, meta, host="::1") as direct:
            wait(lambda: int(status(call, gid)["connections"]) == 3, 5)
            with socket.create_connection(("127.0.0.1", port), timeout=4) as extra:
                extra.sendall(hello(identities(meta)[0].hex()))
                closed(extra)
            # Choked peers can obtain proofs but still need an unchoke for file data.
            proof(upgraded, tree, (2, 0, 2, 1))
            direct.sendall(frame(6, block(0)))
            assert packet(direct) == b"\x10" + block(0)
            proof(direct, tree, (0, 1, 2, 3), reject=True)
            proof(direct, tree, (0, 0, 8, 3))
            assert status(call, gid)["uploadLength"] == "0"
            for sock in (old, upgraded, direct):
                unchoke(sock)
                check_block(sock, block(2, 0, 7), DATA[-7:])
            # One writer serializes a file frame followed immediately by its proof.
            req = request(tree, (0, 0, 4, 1))
            upgraded.sendall(frame(6, block(0)) + frame(21, req))
            assert packet(upgraded) == b"\x07" + block(0)[:8] + DATA[:BLOCK]
            assert packet(upgraded) == b"\x16" + req + b"".join(tree[0][:4])
            direct.sendall(frame(6, block(2)) + frame(6, block(3)))
            for index in (2, 3):
                assert packet(direct) == b"\x10" + block(index)
            wait(lambda: int(status(call, gid)["uploadLength"]) == BLOCK + 21, 5)
        remove(call, gid)
        history = [r for r in server.history if r[0] == port]
        assert {r[1] for r in history} == set(identities(meta)), history
        for key in identities(meta):
            last = [r for r in history if r[1] == key][-1]
            assert last[3] == "stopped" and last[6] == BLOCK + 21, history
    print("PASS three handshakes, shared slots, proofs and tracker accounting", flush=True)


def relay(root):
    folder, dest, port = root / "seed", root / "client", free_port()
    meta = seed(folder)
    first, second = identities(meta)
    with engine(folder, *SEED, listen=port) as (call, _), tracker() as (server, url), \
            socket.socket() as bridge, engine(dest, "--bt-backend=libtorrent",
                                               "--seed-time=0") as (client, _):
        gid = add(call, meta)
        serving(call, gid, len(DATA))
        # Only the client's tracker points to the relay. Check the handshake on
        # the actual download connection, then pass the rest through unchanged.
        bridge.bind(("127.0.0.1", 0))
        bridge.settimeout(12)
        bridge.listen()
        server.seed_port = bridge.getsockname()[1]
        meta[b"announce"] = url.encode()
        download = add(client, meta)
        with bridge.accept()[0] as remote, socket.create_connection(("127.0.0.1", port),
                                                                   timeout=8) as local:
            remote.settimeout(8)
            msg = read(remote, 68)
            assert msg[28:48] == second or (msg[28:48] == first and msg[27] & 0x10), msg
            local.sendall(msg)
            reply = read(local, 68)
            assert reply[28:48] == second, reply
            remote.sendall(reply)
            end = time.monotonic() + 15
            while time.monotonic() < end:
                ready, _, _ = select.select([local, remote], [], [], 1)
                if not ready:
                    if status(client, download, "complete"):
                        break
                    continue
                src = ready[0]
                try:
                    chunk = src.recv(65536)
                    if not chunk:
                        break
                    (remote if src is local else local).sendall(chunk)
                except (ConnectionResetError, ConnectionAbortedError):
                    # A client may reset immediately after completing the download.
                    break
        finished = wait(lambda: status(client, download, "complete"), 6)
        assert finished["btBackend"] == "libtorrent", finished
        verify(dest / "a", DATA)
        wait(lambda: int(status(call, gid)["uploadLength"]) == len(DATA), 6)
        remove(call, gid)
    print("PASS libtorrent downloaded over a confirmed v2 connection", flush=True)


def partial(root):
    folder, port = root / "partial", free_port()
    files = [SMALL, b"", sample(PIECE), sample(PIECE + 7)]
    meta = torrent(files, PIECE, True, tail=True)[0]
    selected = len(SMALL) + len(files[3])
    skipped = folder / "root/c"
    skipped.parent.mkdir(parents=True)
    skipped.write_bytes(b"untouched")
    with origin(payload={"/files/root/a": SMALL, "/files/root/d": files[3]}) as web:
        for restart in (False, True):
            with engine(folder, "--bt-backend=native", "--allow-overwrite=true",
                        listen=port, restore=(gid,) if restart else ()) as (call, _):
                if restart:
                    call("unpause", gid)
                else:
                    gid = add(call, meta, [web.url + "/files/"],
                              **{"select-file": "1,2,4", "index-out": "4=renamed.bin"})
                serving(call, gid, selected)
                mode = "upgrade" if restart else "direct"
                with peer(port, meta, mode, b"\xb0") as sock:
                    proof(sock, layers(files[2]), (0, 0, 2, 1), reject=True)
                    proof(sock, layers(files[3]), (0, 4, 4, 2))
                    unchoke(sock)
                    sock.sendall(frame(6, block(1)))
                    assert packet(sock) == b"\x10" + block(1)
                    check_block(sock, block(0, BLOCK, 3), SMALL[-3:])
                    check_block(sock, block(3), files[3][-7:].ljust(BLOCK, b"\0"))
                    call("pause", gid)
                    wait(lambda: status(call, gid, "paused"), 6)
                    closed(sock)
                call("saveSession")
                assert not (folder / "root/.pad").exists()
                verify(folder / "renamed.bin", files[3])
                verify(skipped, b"untouched")
    print("PASS download handoff, selection, virtual tail, pause and restart", flush=True)


def damaged(root):
    folder, port = root / "damaged", free_port()
    meta = seed(folder)
    with engine(folder, *SEED, listen=port) as (call, proc):
        gid = add(call, meta)
        serving(call, gid, len(DATA))
        with peer(port, meta) as sock:
            tree = layers(DATA)
            proof(sock, tree, (0, 0, 2, 3))
            with (folder / "a").open("r+b") as out:
                out.seek(3 * BLOCK)
                out.write(bytes([DATA[3 * BLOCK] ^ 1]))
            proof(sock, tree, (0, 0, 2, 3), reject=True)
            closed(sock)
        s = wait(lambda: (r := call("tellStatus", gid))["status"] == "error" and r, 6)
        assert s["uploadLength"] == "0" and "Changed v2 seed piece" in s["errorMessage"], s
        call("shutdown")
        assert proc.wait(8) == 1
    print("PASS same-piece damage outside the query rejected before task error", flush=True)


def limits(root):
    # A 32 KiB proof cannot fit a single minimum 16 KiB token burst.
    data = sample(1024 * BLOCK - 17)
    tree = layers(data)
    fields = (0, 0, 1024, 9)
    for limit in ("max-upload-limit", "max-overall-upload-limit"):
        folder, port = root / limit, free_port()
        meta = seed(folder, data)
        with engine(folder, *SEED, f"--{limit}=16K", "--seed-ratio=0.001",
                    listen=port) as (call, _):
            gid = add(call, meta)
            serving(call, gid, len(data))
            with peer(port, meta, bits=b"\xff" * 32) as sock:
                unchoke(sock)
                start = time.monotonic()
                proof(sock, tree, fields)
                elapsed = time.monotonic() - start
                assert elapsed >= .75, (limit, elapsed)
                # The bucket is empty. Cancel one pending file block, then
                # withdraw interest in the next. Neither can consume file credit.
                sock.sendall(frame(6, block(0)) + frame(8, block(0)))
                assert packet(sock) == b"\x10" + block(0)
                sock.sendall(frame(6, block(1)) + frame(3))
                assert packet(sock) == b"\x00"
                assert packet(sock) == b"\x10" + block(1)
                proof(sock, tree, (0, 0, 2, 9))
                assert status(call, gid)["uploadLength"] == "0"
                sock.sendall(frame(21, request(tree, fields)))
                assert not select.select([sock], [], [], .15)[0]
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"), 6)
                closed(sock)
            remove(call, gid)
        print("PASS", limit, "proof pacing, cancellation and ratio", flush=True)


def shared_budget(root):
    folder, port = root / "shared", free_port()
    data = sample(2 * BLOCK + 3)
    seed(folder, data)
    first = torrent([data], 1024 * BLOCK, True)[0]
    first[b"announce"] = TRACKER.encode()
    second = hybrid()
    second[b"announce"] = TRACKER.encode()
    (folder / "other.bin").write_bytes(DATA)
    tree = layers(DATA)
    with engine(folder, *SEED, "--max-concurrent-downloads=2", listen=port) as (call, _):
        a = add(call, first)
        serving(call, a, len(data))
        b = add(call, second, **{"index-out": "1=other.bin"})
        serving(call, b, len(DATA))
        with ExitStack() as stack, peer(port, second) as reader:
            # Eight 16 MiB reservations exhaust the 128 MiB shared data budget.
            for _ in range(8):
                holder = stack.enter_context(peer(port, first, bits=b"\x80"))
                unchoke(holder)
            proof(reader, tree, (0, 0, 2, 3), reject=True)
            proof(reader, tree, (2, 0, 2, 1))  # Metadata needs no data buffer.
            holder.close()
            wait(lambda: int(status(call, a)["connections"]) == 7, 5)
            proof(reader, tree, (0, 0, 2, 3))
            call("pause", a)
            wait(lambda: status(call, a, "paused"), 6)
            for key in identities(first):
                with socket.create_connection(("127.0.0.1", port), timeout=4) as stale:
                    stale.sendall(hello(key.hex()))
                    closed(stale)
            proof(reader, tree, (0, 4, 4, 3))
            assert status(call, b)["uploadLength"] == "0"
        remove(call, b)
        remove(call, a)
    print("PASS shared buffer exhaustion, recovery and route ownership", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for case in (coexist, relay, partial, shared_budget, damaged, limits):
            case(root)
