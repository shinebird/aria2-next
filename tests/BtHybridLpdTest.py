"""Hybrid local discovery over loopback multicast only (zero hops)."""
from contextlib import ExitStack
from pathlib import Path
import re
import select
import socket
import tempfile

from BtHybridMetadataTest import magnet
from BtHybridTest import (BLOCK, DATA, PIECE, SMALL, add, engine, free_port, hybrid, read, remove,
                          serving, status, verify, wait)
from BtHybridTrackerTest import bridge, routes
from BtLpdBackendTest import Group, NAME, flags
from BtV2BackendTest import pure, send, source
from BtV2SeedTest import block, check_block, identities, peer, unchoke
from BtV2SwarmTest import outgoing


def keys(meta):
    return [h.hex().encode() for h in identities(meta)]


def expect(group, port, hashes):
    data = group.receive(6)
    header = group.header + f"Port: {port}\r\n".encode()
    fields = b"".join(b"Infohash: " + h + b"\r\n" for h in hashes)
    assert data and re.fullmatch(re.escape(header + fields) + rb"cookie: [0-9a-f]{16}\r\n\r\n\r\n", data), data


def offer(group, sock, hashes):
    group.send(sock.getsockname()[1], hashes)


def idle(sock):
    assert not select.select([sock], [], [], .25)[0], "unexpected outbound connection"


def finish(call, gid, folder, meta):
    state = wait(lambda: status(call, gid, "complete"), 6)
    assert state["btBackend"] == "native" and state["infoHash"] == identities(meta)[0].hex(), state
    verify(folder / "a", SMALL)


def dual(root):
    folder, port, meta = root / "dual", free_port(), hybrid()
    with ExitStack() as stack, bridge("::1") as (sock, _):
        four, six = Group(stack), Group(stack, True)
        with engine(folder, *flags(NAME), listen=port) as (call, _):
            gid = add(call, meta, **{"seed-time": "1"})
            for group in four, six:
                expect(group, port, keys(meta))
            offer(six, sock, keys(meta)[1:])
            with source(sock, meta, b"\xe0") as writer:
                send(writer, {0: DATA[:PIECE], 1: DATA[PIECE:2 * PIECE], 2: DATA[-7:]})
            serving(call, gid, len(DATA))
            verify(folder / "a", DATA)
            for host, mode in (four.local, "v1"), (six.local, "direct"):
                with peer(port, meta, mode=mode, host=host) as conn:
                    unchoke(conn)
                    check_block(conn, block(2, 0, 7), DATA[-7:])
            # Another endpoint must not trigger a download after handoff.
            with bridge() as (other, _):
                offer(four, other, keys(meta))
                idle(other)
            four.quiet()
            six.quiet()
            remove(call, gid)


def alternate(root):
    for first in (0, 1):
        folder, port, meta = root / f"alternate-{first}", free_port(), hybrid(SMALL)
        hashes = keys(meta)[::-1] if first else keys(meta)
        with ExitStack() as stack, bridge() as (sock, _):
            group = Group(stack)
            with engine(folder, *flags(), listen=port) as (call, _):
                gid = add(call, meta)
                expect(group, port, keys(meta))
                offer(group, sock, hashes)
                with sock.accept()[0] as rejected:
                    rejected.settimeout(5)
                    msg = read(rejected, 68)
                    assert msg[28:48].hex().encode() == hashes[0] and bool(msg[27] & 16) == (first == 0)
                    offer(group, sock, hashes)
                    idle(sock)
                other = outgoing if first else source
                with other(sock, meta, b"\x80") as writer:
                    send(writer, {0: SMALL})
                finish(call, gid, folder, meta)
                idle(sock)


def local_seed(root):
    folder, port, meta = root / "seed", free_port(), hybrid()
    folder.mkdir()
    (folder / "a").write_bytes(DATA)
    with ExitStack() as stack, bridge() as (sock, _):
        group = Group(stack)
        # Start the downloader first so the native seed's initial packet is its only source.
        dest, target = root / "relay", free_port()
        with engine(dest, *flags(), "--peer-id-prefix=" + "M" * 20, listen=target) as (get, _):
            client = add(get, meta)
            expect(group, target, keys(meta))
            with engine(folder, *flags(), "--check-integrity=true", listen=port) as (call, _):
                gid = add(call, meta, **{"seed-time": "1"})
                serving(call, gid, len(DATA))
                expect(group, port, keys(meta))
                wait(lambda: status(get, client, "complete"), 8)
                verify(dest / "a", DATA)
                assert int(status(call, gid)["uploadLength"]) == len(DATA)
                offer(group, sock, keys(meta))
                idle(sock)
                with peer(port, meta) as conn:
                    unchoke(conn)
                    check_block(conn, block(0), DATA[:BLOCK])
                remove(call, gid)


def resume(root):
    folder, port, meta = root / "resume", free_port(), hybrid(SMALL)
    with ExitStack() as stack, bridge() as (sock, _):
        group = Group(stack)
        with engine(folder, *flags(), listen=port) as (call, _):
            gid = add(call, meta)
            expect(group, port, keys(meta))
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 6)
            offer(group, sock, keys(meta))
            idle(sock)
            call("unpause", gid)
            wait(lambda: status(call, gid, "active"), 6)
            group.quiet()
            offer(group, sock, keys(meta)[1:])
            with source(sock, meta, b"\x80") as writer:
                send(writer, {0: SMALL})
            finish(call, gid, folder, meta)


def no_listener(root):
    folder, meta = root / "receive-only", hybrid(SMALL)
    with ExitStack() as stack, routes(meta) as job, bridge() as (sock, _), socket.socket() as busy:
        busy.bind(("0.0.0.0", 0))
        busy.listen()
        group = Group(stack)
        with engine(folder, *flags(), listen=busy.getsockname()[1]) as (call, _):
            gid = add(call, meta)
            wait(lambda: all(job.records), 6)
            group.quiet()
            offer(group, sock, keys(meta)[1:])
            with source(sock, meta, b"\x80") as writer:
                send(writer, {0: SMALL})
            finish(call, gid, folder, meta)
            group.quiet()


def isolation(root):
    for kind in ("private", "metadata", "disabled"):
        meta, port = hybrid(SMALL), free_port()
        if kind == "private":
            meta[b"info"][b"private"] = 1
        with ExitStack() as stack, routes(meta) as job, bridge() as (sock, _):
            group = Group(stack)
            with engine(root / kind, *flags(), "-j2", listen=port) as (call, _):
                if kind == "metadata":
                    gid = call("addUri", [magnet(meta, meta[b"announce"].decode())])
                else:
                    opts = {"bt-enable-lpd": "false"} if kind == "disabled" else {}
                    gid = add(call, meta, **opts)
                wait(lambda: all(job.records), 6)
                assert status(call, gid)["btBackend"] == "native"
                group.quiet()
                # A public sibling starts the shared receiver, without registering the excluded task.
                public = pure([DATA])
                other = add(call, public, **{"index-out": "1=public.bin"})
                expect(group, port, keys(public)[1:])
                offer(group, sock, keys(meta))
                idle(sock)
                remove(call, gid)
                remove(call, other)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        for test in (dual, alternate, local_seed, resume, no_listener, isolation):
            test(Path(tmp))
            print("PASS", test.__name__, flush=True)
