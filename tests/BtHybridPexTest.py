"""Hybrid PEX referrals using loopback TCP peers and a two-identity tracker."""
from contextlib import contextmanager
from pathlib import Path
import select
import socket
import tempfile

from BtHybridTrackerTest import (SMALL, add, bridge, engine, frame, hello, hybrid, outgoing, packet,
                                 read, remove, routes, send, source, status, verify, wait)
from BtPexTest import (LOCAL_ID, NATIVE, PEX, REMOTE_ID, check_mapping, compact, extension, mapping,
                       metadata_request)
from BtV2SeedTest import closed
from TorrentTest import encode


def idle(listener):
    assert not select.select([listener], [], [], .25)[0], "unexpected extra connection"


@contextmanager
def handshake(listener, key, upgrade):
    with listener.accept()[0] as conn:
        conn.settimeout(5)
        msg = read(conn, 68)
        assert msg[28:48] == key and bool(msg[27] & 16) == upgrade, msg
        yield conn


def refer(conn, meta, address):
    # Send the same reachable endpoint twice. A metadata response confirms
    # that the peer has processed the preceding PEX message.
    field = b"added" if len(address) == 6 else b"added6"
    peers = {field: address * 2, field + b".f": b"\x10\x10"}
    conn.sendall(extension(LOCAL_ID, peers) + metadata_request(0, 0))
    info = encode(meta[b"info"])
    reply = extension(9, {b"msg_type": 1, b"piece": 0, b"total_size": len(info)}, info)
    while True:
        msg = packet(conn)
        if msg == reply[4:]:
            return
        assert msg[:2] == bytes([20, REMOTE_ID]), msg


@contextmanager
def referrer(relay, key, upgrade, enabled=True):
    with handshake(relay, key, upgrade) as conn:
        msg = bytearray(hello(key.hex()))
        msg[25] |= 16
        msg[48:] = b"R" * 20 if upgrade else b"S" * 20
        conn.sendall(msg)
        check_mapping(conn, enabled)
        assert packet(conn) == b"\x02"
        conn.sendall(mapping(REMOTE_ID) + frame(5, b"\0") + frame(1))
        yield conn


@contextmanager
def swarm(folder, via=0, host="127.0.0.1", policy="public", explicit=False):
    meta = hybrid(SMALL)
    if policy == "private":
        meta[b"info"][b"private"] = 1
    pex = "--enable-peer-exchange=false" if policy == "disabled" else PEX
    with routes(meta) as job, bridge() as (relay, addr), bridge(host) as (target, dst), \
            engine(folder, *NATIVE, pex) as (call, _):
        job.endpoints[via] = addr
        if explicit:
            job.endpoints[1 - via] = dst
        gid = add(call, meta)
        with referrer(relay, job.keys[via], not via, policy == "public") as conn:
            if not explicit:
                refer(conn, meta, dst)
            yield call, gid, meta, target, job.keys, conn, dst


def complete(call, gid, folder, listener, v1):
    state = wait(lambda: status(call, gid, "complete"), 6)
    assert state["btBackend"] == "native" and state["infoHash"] == v1.hex(), state
    verify(folder / "a", SMALL)
    idle(listener)


def v2_only(root):
    for via, host in enumerate(("127.0.0.1", "::1")):
        folder = root / f"v2-only-{via}"
        with swarm(folder, via, host) as (call, gid, meta, sock, keys, *_):
            with handshake(sock, keys[0], True):
                idle(sock)
            with source(sock, meta, b"\x80") as conn:
                send(conn, {0: SMALL})
            complete(call, gid, folder, sock, keys[0])


def first_success(root):
    for upgrade in (False, True):
        folder = root / f"first-{upgrade}"
        with swarm(folder) as (call, gid, meta, sock, keys, *_):
            with outgoing(sock, meta, b"\x80", v2=upgrade) as conn:
                send(conn, {0: SMALL})
            complete(call, gid, folder, sock, keys[0])


def overlap(root):
    # The tracker supplies the target first. Its explicit identity wins even
    # when the referral comes in while that connection is still negotiating.
    for first in (0, 1):
        folder = root / f"tracker-{first}"
        with swarm(folder, via=1 - first, explicit=True) as (call, gid, meta, sock, keys, relay, dst):
            with handshake(sock, keys[first], not first):
                if first:
                    refer(relay, meta, dst)
                idle(sock)
            if not first:
                # Without the referral there is no reason to try v2 yet.
                idle(sock)
                refer(relay, meta, dst)
            other = outgoing if first else source
            with other(sock, meta, b"\x80") as conn:
                send(conn, {0: SMALL})
            complete(call, gid, folder, sock, keys[0])


def repeated(root):
    meta = hybrid(SMALL)
    with routes(meta) as job, bridge() as (a, addr), bridge() as (b, addr2), \
            bridge() as (target, dst), engine(root / "repeat", *NATIVE, PEX) as (call, _):
        job.endpoints = [addr, addr2]
        gid = add(call, meta)
        with referrer(a, job.keys[0], True) as one, referrer(b, job.keys[1], False) as two:
            refer(one, meta, dst)
            with handshake(target, job.keys[0], True):
                idle(target)
            with handshake(target, job.keys[1], False):
                idle(target)
            # A second independent referral cannot reopen the exhausted pair.
            refer(two, meta, dst)
            idle(target)
            remove(call, gid)


def refused(root):
    meta = hybrid(SMALL)
    with routes(meta) as job, bridge() as (relay, addr), socket.socket() as target, \
            bridge() as (barrier, last), engine(root / "refused", *NATIVE, PEX,
                                                "--bt-max-peers=2") as (call, _):
        target.bind(("127.0.0.1", 0))
        dst = compact(target.getsockname()[1])
        # Keep the relay in one slot. The final peer can only connect after
        # the bound but non-listening target has refused the other slot.
        job.endpoints = [addr, dst + last]
        job.hold.add((1, "started"))
        gid = add(call, meta)
        with referrer(relay, job.keys[0], True) as conn:
            job.gate.set()
            with handshake(barrier, job.keys[1], False):
                target.listen()
            refer(conn, meta, dst)
            idle(target)
            remove(call, gid)


def bounded(root):
    for action in ("established", "pause", "remove"):
        with swarm(root / action) as (call, gid, meta, sock, keys, *_):
            if action == "established":
                # A disconnect after the handshake is not a version mismatch.
                with outgoing(sock, meta, v2=False):
                    pass
            else:
                with handshake(sock, keys[0], True) as conn:
                    if action == "pause":
                        call("pause", gid)
                        wait(lambda: status(call, gid, "paused"), 5)
                    else:
                        remove(call, gid)
                    closed(conn)
            idle(sock)
            if action != "remove":
                remove(call, gid)


def isolation(root):
    for policy in ("private", "disabled"):
        with swarm(root / policy, policy=policy) as (call, gid, _, sock, *_):
            idle(sock)
            assert status(call, gid)["btBackend"] == "native"
            remove(call, gid)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        for test in (v2_only, first_success, overlap, repeated, refused, bounded, isolation):
            test(Path(tmp))
            print("PASS", test.__name__, flush=True)
