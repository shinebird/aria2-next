"""Pure v2 magnet parents, hash proofs and seed handoff. All endpoints are loopback."""
from contextlib import contextmanager
from pathlib import Path
import select
import socket
import struct
import tempfile
from urllib.parse import quote

from BtV2BackendTest import (BLOCK, DATA, NATIVE, PIECE, SMALL, Node, add, block, check_block,
                             closed, digest, encode, engine, frame, free_port, hello, layers,
                             listener, packet, peer, proof, pure, read, remove, row, sample,
                             seeding, serving, settings, status, torrent, tracker, unchoke,
                             verify, wait)
from BtMetadataDownloadTest import data, expect, extension, message
from BtMetadataSessionTest import ONLY, child_of
from BtV2HashResponderTest import request
from BtWebSeedTest import origin

LOAD = {"bt-load-saved-metadata": "true"}


def magnet(meta, *urls):
    return "magnet:?xt=urn:btmh:1220" + digest(meta).hex() + "".join(
        "&tr=" + quote(url, safe="") for url in urls)


def cache(folder, meta):
    return folder / (digest(meta).hex() + ".torrent")


def finished(call, gid, folder, meta, *urls):
    state = wait(lambda: status(call, gid, "complete"), 12)
    assert state["btBackend"] == "native" and state["infoHash"] == digest(meta).hex(), state
    assert not state.get("followedBy") and not state["files"]
    expected = dict(meta)
    if urls:
        expected[b"announce-list"] = [[url.encode()] for url in urls]
    raw = cache(folder, meta).read_bytes()
    assert raw == encode(expected), (len(raw), len(encode(expected)))
    assert int(state["completedLength"]) == int(state["totalLength"]) == len(raw)


@contextmanager
def connect(bridge, meta, info=True):
    with bridge.accept()[0] as sock:
        sock.settimeout(7)
        key = digest(meta)[:20]
        h = read(sock, 68)
        assert h[28:48] == key and h[25] & 16 and not h[27] & 16
        # A peer serving only hashes need not support BEP 10.
        reply = bytearray(hello(key.hex()))
        if info:
            reply[25] |= 16
        sock.sendall(reply)
        if info:
            expect(sock, extension(0, {b"m": {b"ut_metadata": 1}}))
            raw = encode(meta[b"info"])
            sock.sendall(extension(0, {b"m": {b"ut_metadata": 42}, b"metadata_size": len(raw)}))
            count = (len(raw) + BLOCK - 1) // BLOCK
            for i in range(count):
                expect(sock, message(0, i, 42))
            for i in reversed(range(count)):
                sock.sendall(data(raw, i))
        yield sock


def hashes(sock, tree, fields, fault=None):
    query = request(tree, fields)
    assert packet(sock) == b"\x15" + query, fields
    if fault == "hold":
        return
    if fault == "reject":
        sock.sendall(frame(23, query))
        return
    base, first, count, depth = fields
    nodes = tree[base][first:first + count]
    for level in range(count.bit_length() - 1, depth + 1):
        nodes.append(tree[base + level][(first >> level) ^ 1])
    reply = bytearray(query + b"".join(nodes))
    if fault == "corrupt":
        reply[-1] ^= 1
    sock.sendall(frame(22, reply))


def replace_peer(root):
    folder = root / "retry"
    payload = sample(512 * BLOCK + 7)
    meta = torrent([payload], BLOCK, False)[0]
    meta[b"info"][b"extra"] = b"x" * (BLOCK * 2)
    tree = layers(payload)
    with tracker() as (one, a), listener(one) as first, tracker() as (two, b), listener(two) as second, \
            tracker() as (three, c), listener(three) as third, engine(folder, NATIVE) as (call, _):
        gid = call("addUri", [magnet(meta, a, b, c)], ONLY)
        with connect(first, meta) as sock:
            hashes(sock, tree, (0, 0, 512, 9))
            hashes(sock, tree, (0, 512, 2, 9), "corrupt")
            closed(sock)
        assert not cache(folder, meta).exists()
        with connect(second, meta, False) as sock:
            hashes(sock, tree, (0, 512, 2, 9), "reject")
            closed(sock)
        with connect(third, meta, False) as sock:
            hashes(sock, tree, (0, 512, 2, 9))
        finished(call, gid, folder, meta, a, b, c)
        for server in (one, two, three):
            assert [x[3] for x in server.history] == ["started", "stopped"], server.history
            assert {x[1] for x in server.history} == {digest(meta)[:20]}
    print("PASS 513 pieces, out-of-order info, invalid proof, reject and cross-tier continuation", flush=True)


def lookup(root, host):
    folder = root / ("v6" if host == "::1" else "v4")
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    meta = pure([DATA])
    with Node(host) as node, socket.socket(family) as bridge, engine(folder, *settings(node)) as (call, _):
        bridge.bind((host, 0))
        bridge.listen()
        bridge.settimeout(9)
        key = digest(meta)[:20]
        node.peers[key] = socket.inet_pton(family, host) + struct.pack("!H", bridge.getsockname()[1])
        gid = call("addUri", [magnet(meta)], ONLY)
        with connect(bridge, meta) as sock:
            hashes(sock, layers(DATA), (2, 0, 4, 1))
        finished(call, gid, folder, meta)
        assert [q[0] for q in node.queries] == [key] and not node.announces
    print("PASS lookup only, verified 32-byte cache", host, flush=True)


def interop(root, backend):
    src, dest = root / (backend + "-seed"), root / backend
    src.mkdir()
    (src / "a").write_bytes(DATA)
    seed_port = free_port()
    with tracker() as (server, url), engine(src, "--bt-backend=" + backend,
                                            "--check-integrity=true", listen=seed_port) as (seed, _):
        server.seed_port = seed_port
        meta = pure([DATA])
        gid = add(seed, {**meta, b"announce": url.encode()})
        wait(lambda: seeding(seed, gid))
        assert status(seed, gid)["btBackend"] == backend
        port = free_port()
        with engine(dest, NATIVE, listen=port) as (call, _):
            parent = call("addUri", [magnet(meta, url)], {"pause-metadata": "true", "bt-save-metadata": "true"})
            child = child_of(call, parent, digest(meta).hex(), "native")
            assert status(call, parent, "complete")["btBackend"] == "native"
            assert cache(dest, meta).read_bytes() == encode({**meta, b"announce-list": [[url.encode()]]})
            call("unpause", child)
            serving(call, child, len(DATA))
            verify(dest / "a", DATA)
            with peer(port, meta, host="::1") as reader:
                proof(reader, layers(DATA), (2, 0, 4, 1))
                unchoke(reader)
                check_block(reader, block(2, 0, 7), DATA[-7:])
            remove(call, child)
        remove(seed, gid)
    print("PASS", backend, "to native parent, content and seeding", flush=True)


def cached(root):
    folder = root / "partial-cache"
    meta = pure([DATA, SMALL, DATA[:-1], DATA, b""])
    tree = layers(DATA)
    keep = dict(meta[b"piece layers"])
    del keep[tree[-1][0]]
    assert len(keep) == 1
    path = cache(folder, meta)
    with tracker() as (server, url), listener(server) as bridge:
        # Only the cache supplies the tracker. All original cache bytes survive a restart.
        old = encode({**meta, b"piece layers": keep, b"announce": url.encode()})
        with engine(folder, NATIVE) as (call, _):
            path.write_bytes(old)
            gid = call("addUri", [magnet(meta)], {**LOAD, "pause-metadata": "true"})
            with connect(bridge, meta, False) as sock:
                hashes(sock, tree, (2, 0, 4, 1), "hold")
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"), 6)
                closed(sock)
            call("saveSession")
            assert path.read_bytes() == old
        path.unlink()
        with engine(folder, NATIVE, restore=(gid,)) as (call, _):
            s = status(call, gid, "paused")
            assert s["btBackend"] == "native" and not s["files"] and s["completedLength"] == "0", s
            call("unpause", gid)
            with connect(bridge, meta, False) as sock:
                hashes(sock, tree, (2, 0, 4, 1))
            child = child_of(call, gid, digest(meta).hex(), "native")
            assert len(status(call, child, "paused")["files"]) == 5
            remove(call, child)
            assert not path.exists()
    print("PASS cache-only tracker, shared root, missing layer only, pause and restart", flush=True)


def restart(root):
    folder = root / "restart"
    meta = pure([DATA])
    with tracker() as (server, url), listener(server) as bridge:
        with engine(folder, NATIVE) as (call, _):
            gid = call("addUri", [magnet(meta, url)], ONLY)
            with connect(bridge, meta) as sock:
                hashes(sock, layers(DATA), (2, 0, 4, 1), "hold")
                call("pause", gid)
                s = wait(lambda: status(call, gid, "paused"), 5)
                assert s["completedLength"] == "0" and not s.get("followedBy")
                closed(sock)
            assert not cache(folder, meta).exists()
            assert row(folder, "SELECT count(*) FROM task_proto_ext WHERE task_id IN "
                       "(SELECT task_id FROM tasks WHERE gid=?)", gid) == (0,)
            call("saveSession")
        with engine(folder, NATIVE, restore=(gid,)) as (call, _):
            assert status(call, gid, "paused")["btBackend"] == "native"
            call("unpause", gid)
            with connect(bridge, meta) as sock:
                hashes(sock, layers(DATA), (2, 0, 4, 1))
            finished(call, gid, folder, meta, url)
    print("PASS no partial data saved, same parent GID and fresh discovery", flush=True)


def web(root):
    folder = root / "web"
    meta = pure([SMALL])
    with tracker() as (server, url), listener(server) as bridge, origin(payload=SMALL) as web_seed, \
            engine(folder, NATIVE, "--seed-time=0") as (call, _):
        uri = magnet(meta, url) + "&ws=" + quote(web_seed.url + "/object", safe="")
        parent = call("addUri", [uri], {"pause-metadata": "true"})
        with connect(bridge, meta) as sock:
            closed(sock)
        assert not web_seed.gets
        assert wait(lambda: status(call, parent, "complete"))["btBackend"] == "native"
        child = child_of(call, parent, digest(meta).hex(), "native")
        call("unpause", child)
        with bridge.accept()[0]:
            pass
        wait(lambda: status(call, child, "complete"), 10)
        verify(folder / "a", SMALL)
        assert [(p, bounds) for p, bounds, _ in web_seed.gets] == [("/object", "bytes=0-16386")]
    print("PASS single-piece root without hash requests, magnet WebSeed used by child", flush=True)


def invalid(root):
    folder = root / "wrong"
    meta = pure([DATA])
    key = digest(meta)
    wrong = key[:-1] + bytes([key[-1] ^ 1])
    with tracker() as (server, url), listener(server) as bridge, \
            engine(folder, NATIVE, "--bt-stop-timeout=2") as (call, proc):
        uri = magnet(meta, url).replace(key.hex(), wrong.hex())
        gid = call("addUri", [uri], ONLY)
        with connect(bridge, meta) as sock:
            closed(sock)
        result = wait(lambda: (s := call("tellStatus", gid))["status"] == "error" and s, 6)
        assert result["btBackend"] == "native" and result["completedLength"] == "0", result
        assert not result.get("followedBy") and not list(folder.glob("*.torrent"))
        call("shutdown")
        assert proc.wait(12) == int(result["errorCode"])
    print("PASS matching network prefix cannot substitute for a full info hash", flush=True)


def cache_conflict(root):
    folder = root / "conflict"
    meta = pure([DATA])
    old = encode({b"info": meta[b"info"], b"piece layers": {}})
    with tracker() as (server, url), listener(server) as bridge, engine(folder, NATIVE) as (call, proc):
        path = cache(folder, meta)
        path.write_bytes(old)
        for save in (False, True):
            opts = {**LOAD, "bt-metadata-only": "true", "bt-save-metadata": str(save).lower()}
            gid = call("addUri", [magnet(meta, url)], opts)
            with connect(bridge, meta, False) as sock:
                hashes(sock, layers(DATA), (2, 0, 4, 1))
            s = wait(lambda: (v := call("tellStatus", gid))["status"] in ("complete", "error") and v)
            assert path.read_bytes() == old and s["btBackend"] == "native" and not s.get("followedBy")
            if save:
                assert s["status"] == "error" and s["errorCode"] == "13", s
                call("shutdown")
                assert proc.wait(12) == 13
            else:
                assert s["status"] == "complete" and int(s["completedLength"]) > len(old), s
    print("PASS metadata-only fills empty layers and protects an occupied cache path", flush=True)


def limited(root):
    folder = root / "limited"
    payload = sample(512 * BLOCK + 7)
    meta = torrent([payload], BLOCK, False)[0]
    with tracker() as (server, url), listener(server) as bridge, \
            engine(folder, NATIVE, "--max-bt-download-limit=1") as (call, _):
        gid = call("addUri", [magnet(meta, url)], ONLY)
        with connect(bridge, meta) as sock:
            assert not select.select([sock], [], [], 0.3)[0]
            assert status(call, gid)["completedLength"] == "0"
            call("changeGlobalOption", {"max-bt-download-limit": "0"})
            tree = layers(payload)
            hashes(sock, tree, (0, 0, 512, 9))
            hashes(sock, tree, (0, 512, 2, 9))
        finished(call, gid, folder, meta, url)
    print("PASS shared pacing and live removal of the limit on large proofs", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        replace_peer(root)
        restart(root)
        cached(root)
        web(root)
        invalid(root)
        cache_conflict(root)
        limited(root)
        for host in ("127.0.0.1", "::1"):
            lookup(root, host)
        for backend in ("native", "libtorrent"):
            interop(root, backend)
