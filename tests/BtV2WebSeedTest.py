"""Native pure v2 WebSeeds and cached magnet metadata on loopback."""
from pathlib import Path
import shutil
import tempfile
from urllib.parse import quote

from BtBackendTest import NATIVE, engine, row, status, verify
from BtHybridTest import (BLOCK, DATA, PIECE, SMALL, TRACKER, add, encode, frame, free_port,
                          remove, sample, serving, tracker, wait)
from BtHttpsTrackerTest import certificate
from BtV2BackendTest import FILES, digest, pure, send, source
from BtV2SeedTest import block, check_block, layers, packet, peer, proof, unchoke
from BtV2SwarmTest import listener, take
from BtWebSeedBackendTest import interval
from BtWebSeedMultiTest import requests
from BtWebSeedTest import origin


def magnet(meta, url):
    return "magnet:?xt=urn:btmh:1220" + digest(meta).hex() + "&ws=" + quote(url, safe="")


def complete(call, gid, meta, length):
    s = wait(lambda: status(call, gid, "complete"), 10)
    assert s["btBackend"] == "native" and s["infoHash"] == digest(meta).hex(), s
    assert int(s["totalLength"]) == int(s["completedLength"]) == length, s


def admission(root):
    folder = root / "admission"
    url = "http://127.0.0.1:1/base/"
    meta = pure([DATA])
    missing = {b"info": meta[b"info"]}
    private = pure([DATA], TRACKER)
    private[b"info"][b"private"] = 1
    ambiguous = pure([SMALL])
    tree = ambiguous[b"info"][b"file tree"]
    tree[b"sub/file"] = tree.pop(b"a")
    with engine(folder, *NATIVE) as (call, _):
        for t, link in ((missing, url), (private, url), (ambiguous, url),
                        ({**meta, b"httpseeds": [url.encode()]}, url)):
            gid = add(call, t, [link], pause="true")
            assert status(call, gid, "paused")["btBackend"] == "libtorrent"
            remove(call, gid)
        gid = add(call, meta, [url + "#frag"], pause="true")
        assert status(call, gid, "paused")["btBackend"] == "native"
        remove(call, gid)

        cache = folder / (digest(meta).hex() + ".torrent")
        opts = {"bt-load-saved-metadata": "true", "pause": "true"}
        uri = magnet(meta, url)
        for saved, suffix, hit, expected in ((pure([SMALL]), "", False, "libtorrent"),
                                             (missing, "", True, "libtorrent"),
                                             (meta, "&x.pe=127.0.0.1:1", True, "native")):
            cache.write_bytes(encode(saved))
            gid = call("addUri", [uri + suffix], opts)
            s = status(call, gid, "paused")
            assert s["btBackend"] == expected and bool(s["files"]) == hit, s
            remove(call, gid)

        # ws= can supply content, but the parent still needs a peer for layers.
        cache.write_bytes(encode(missing))
        gid = call("addUri", [uri + "&tr=" + quote(TRACKER, safe="")], opts)
        s = status(call, gid, "paused")
        assert s["btBackend"] == "native" and not s["files"], s
        remove(call, gid)

        # A network prefix match cannot authenticate the last 12 bytes of a v2 magnet.
        key = digest(meta)
        wrong = (key[:-1] + bytes([key[-1] ^ 1])).hex()
        (folder / (wrong + ".torrent")).write_bytes(encode(meta))
        gid = call("addUri", [uri.replace(key.hex(), wrong)], opts)
        s = status(call, gid, "paused")
        assert s["btBackend"] == "libtorrent" and not s["files"] and s["infoHash"] == wrong, s
        remove(call, gid)
    print("PASS private, invalid path, missing layers, mismatched cache and explicit peer", flush=True)


def single(root):
    for i, (data, suffix, expected) in enumerate((
            (DATA, "/object", "/object"), (sample(PIECE), "/object", "/object"),
            (SMALL, "/base/", "/base/a"), (DATA, "/base/", "/base/a"))):
        folder = root / f"single{i}"
        meta = pure([data])
        # Pure v2's display name need not be the leaf name.
        meta[b"info"][b"name"] = b"display"
        with origin(payload={expected: data}) as web, engine(folder, *NATIVE) as (call, _):
            url = web.url + suffix
            if i % 2 == 0:
                meta[b"url-list"] = url.encode()
            gid = add(call, meta, [url] if i % 2 else [], **{"index-out": "1=local.bin"})
            complete(call, gid, meta, len(data))
            verify(folder / "local.bin", data)
            assert requests(web) == [(expected, interval(0, len(data)))], requests(web)
    print("PASS direct URLs, directory bases, display name, real length and rename", flush=True)


def nested(root):
    folder = root / "nested"
    meta = pure(FILES)
    info = meta[b"info"]
    info[b"name"] = b"root #1"
    tree = info[b"file tree"]
    tree[b"d %.bin"] = tree.pop(b"d")
    info[b"file tree"] = {b"sub": tree}
    names = ["a", "b", "c", "d %.bin"]
    paths = {"/files/root%20%231/sub/" + quote(name): data
             for name, data in zip(names, FILES) if data}
    with origin(payload=paths) as web, engine(folder, *NATIVE) as (call, _):
        meta[b"url-list"] = (web.url + "/files").encode()
        gid = add(call, meta, **{"index-out": "4=local.bin"})
        complete(call, gid, meta, sum(map(len, FILES)))
        for name, data in zip(names, FILES):
            verify(folder / ("local.bin" if name == names[-1] else "root #1/sub/" + name), data)
        assert requests(web) == [(p, interval(0, len(data))) for p, data in paths.items()], requests(web)
        assert not (folder / "root #1/.pad").exists()
    print("PASS original nested paths, escaped components, empty file and alignment gaps", flush=True)


def mirrors(root):
    folder = root / "mirrors"
    with origin("corrupt", payload=DATA) as broken, origin(host="::1", payload=DATA) as good, \
            engine(folder, *NATIVE) as (call, _):
        meta = pure([DATA])
        meta[b"url-list"] = (broken.url + "/first").encode()
        gid = add(call, meta, [good.url + "/second"])
        complete(call, gid, meta, len(DATA))
        verify(folder / "a", DATA)
        assert requests(broken) == [("/first", interval(0, len(DATA)))]
        assert requests(good) == [("/second", interval(0, PIECE))], requests(good)
    print("PASS only the bad piece is retried on the second mirror", flush=True)


def cached_tracker(root):
    folder = root / "tracker"
    meta = pure([DATA])
    key = digest(meta)
    with tracker() as (server, url), listener(server) as bridge, engine(folder, *NATIVE) as (call, _):
        (folder / (key.hex() + ".torrent")).write_bytes(encode(meta))
        uri = "magnet:?xt=urn:btmh:1220" + key.hex() + "&tr=" + quote(url, safe="")
        gid = call("addUri", [uri], {"bt-load-saved-metadata": "true"})
        with source(bridge, meta, b"\xe0") as sock:
            send(sock, {0: DATA[:PIECE], 1: DATA[PIECE:2 * PIECE], 2: DATA[-7:]})
            complete(call, gid, meta, len(DATA))
        verify(folder / "a", DATA)
        assert {r[1] for r in server.history} == {key[:20]}, server.history
    print("PASS complete cache with only the magnet's tracker and direct v2 peers", flush=True)


def resume(root):
    folder, port = root / "resume", free_port()
    skipped = folder / "root/c"
    skipped.parent.mkdir(parents=True)
    skipped.write_bytes(b"untouched")
    tail = FILES[-1]
    meta = pure(FILES)
    cache = folder / (digest(meta).hex() + ".torrent")
    cache.write_bytes(encode(meta))
    total = len(SMALL) + len(tail)
    payload = {"/files/root/a": SMALL, "/files/root/d": tail}
    args = ("--bt-backend=native", "--allow-overwrite=true")
    with origin(lambda i: "body" if i == 1 else "good", payload=payload) as web:
        with engine(folder, *args, listen=port) as (call, _):
            opts = {"bt-load-saved-metadata": "true", "select-file": "1,2,4",
                    "index-out": "4=local.bin"}
            gid = call("addUri", [magnet(meta, web.url + "/files/")], opts)
            assert web.stalled.wait(6), call("tellStatus", gid)
            state = status(call, gid)
            assert state["btBackend"] == "native" and state["infoHash"] == digest(meta).hex(), state
            call("pause", gid)
            paused = wait(lambda: status(call, gid, "paused"), 5)
            assert int(paused["completedLength"]) == len(SMALL), paused
            call("saveSession")
        web.release.set()
        assert row(folder, "SELECT total_length,downloaded_bytes,payload_blob FROM tasks "
                   "JOIN task_proto_ext USING(task_id) WHERE proto_ns='bt.cobalt.selection'") == (
                       total, len(SMALL), b"\x80")
        # Restore the saved torrent and the magnet's ws= without relying on the cache.
        cache.unlink()
        with engine(folder, *args, listen=port, restore=(gid,)) as (call, _):
            s = status(call, gid, "paused")
            assert s["btBackend"] == "native" and int(s["completedLength"]) == len(SMALL), s
            call("unpause", gid)
            serving(call, gid, total)
            with peer(port, meta, bits=b"\xb0", host="::1") as sock:
                proof(sock, layers(tail), (0, 4, 4, 2))
                proof(sock, layers(FILES[2]), (0, 0, 2, 1), reject=True)
                unchoke(sock)
                check_block(sock, block(0, BLOCK, 3), SMALL[-3:])
                check_block(sock, block(3, 0, 7), tail[-7:])
                sock.sendall(frame(6, block(1)))
                assert packet(sock) == b"\x10" + block(1)
            remove(call, gid)
        assert requests(web) == [("/files/root/a", interval(0, len(SMALL))),
                                 ("/files/root/d", interval(0, len(tail))),
                                 ("/files/root/d", interval(0, len(tail)))], requests(web)
        verify(folder / "root/a", SMALL)
        verify(folder / "root/b", b"")
        verify(folder / "local.bin", tail)
        verify(skipped, b"untouched")
        assert not (folder / "root/d").exists()
    print("PASS cached magnet, pause, SQLite restart, selection, seeding and proofs", flush=True)


def mixed(root):
    folder = root / "mixed"
    with tracker() as (server, url), listener(server) as bridge, origin(payload=DATA) as web, \
            engine(folder, *NATIVE) as (call, _):
        meta = pure([DATA], url)
        gid = add(call, meta, [web.url + "/direct"])
        with source(bridge, meta, b"\x80") as sock:
            # Close after one block. The mirror should fill only the remaining ranges.
            ranges = [take(sock) for _ in range(PIECE // BLOCK)]
            assert ranges == [block(0, off) for off in range(0, PIECE, BLOCK)]
            sock.sendall(frame(7, ranges[0][:8] + DATA[:BLOCK]))
            # The following proof response confirms the reader consumed the block.
            proof(sock, layers(DATA), (2, 0, 2, 1))
            assert not web.gets
        complete(call, gid, meta, len(DATA))
        verify(folder / "a", DATA)
        assert requests(web) == [("/direct", interval(a, b)) for a, b in (
            (BLOCK, PIECE), (PIECE, 2 * PIECE), (2 * PIECE, len(DATA)))], requests(web)
        assert server.history[0][3:6] == ("started", 0, 3 * PIECE)
        assert server.history[-1][3:6] == ("stopped", len(DATA), 0), server.history
    print("PASS peer priority and WebSeed gap repair without padding or duplicate blocks", flush=True)


def encrypted(root):
    folder = root / "tls"
    pair = certificate(root, "local", "DNS:localhost")
    with origin(host="localhost", pair=pair, payload=DATA) as web, \
            engine(folder, *NATIVE, f"--ca-certificate={pair[0]}", "--tls-split-client-hello=64",
                   "--tls-split-mode=record") as (call, _):
        meta = pure([DATA])
        gid = add(call, meta, [web.url + "/file"])
        complete(call, gid, meta, len(DATA))
        assert web.names == ["localhost"] and web.records == [64]
        verify(folder / "a", DATA)
    print("PASS verified HTTPS and split handshake", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for case in (admission, single, nested, mirrors, cached_tracker, resume, mixed):
            case(root)
        if shutil.which("openssl"):
            encrypted(root)
