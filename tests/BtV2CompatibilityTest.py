"""Complete v2 metainfo through a single magnet hash or in-place torrent repair."""
from pathlib import Path
import socket
import struct
import subprocess
import tempfile

from BitTorrentTransferTest import EXE
from BtBackendTest import FLAGS
from BtDhtBackendTest import Node, settings
from BtHybridMetadataTest import (DATA, LOAD, NATIVE, ONLY, PIECE, SMALL, add, closed, connect,
                                  digest, encode, engine, free_port, hashes, hybrid, identities,
                                  layers, offer, remove, route, seeding, serving, status, torrent,
                                  tracker, verify, wait)
from BtResumeTest import row
from BtV2BackendTest import listener, pure, send, source
from BtWebSeedTest import origin as web_seed


def single(meta, url, v1):
    ident = identities(meta)[0].hex() if v1 else digest(meta).hex()
    scheme = "btih:" if v1 else "btmh:1220"
    return "magnet:?xt=urn:" + scheme + ident + "&tr=" + url, ident


def online(root, backend):
    src = root / ("source-" + backend)
    src.mkdir()
    meta = hybrid()
    (src / "a").write_bytes(DATA)
    with tracker() as (server, url), engine(src, "--bt-backend=" + backend,
                                            "--check-integrity=true", listen=server.seed_port) as (seed, _):
        origin = add(seed, {**meta, b"announce": url.encode()})
        wait(lambda: seeding(seed, origin))
        assert status(seed, origin)["btBackend"] == backend
        for v1 in (True, False):
            folder = root / (backend + str(v1))
            uri, key = single(meta, url, v1)
            server.only_hash = identities(meta)[0 if v1 else 1]
            with engine(folder, NATIVE, "--bt-stop-timeout=8") as (call, _):
                parent = call("addUri", [uri], {"bt-save-metadata": "true",
                                                 "pause-metadata": "true"})
                s = wait(lambda: status(call, parent, "complete"), 12)
                assert s["btBackend"] == "native" and s["infoHash"] == key, s
                raw = encode({**meta, b"announce-list": [[url.encode()]]})
                assert (folder / (key + ".torrent")).read_bytes() == raw
                assert int(s["completedLength"]) == len(raw)
                child, = s["followedBy"]
                c = status(call, child, "paused")
                assert c["following"] == parent and c["infoHash"] == identities(meta)[0].hex(), c
                assert c["btBackend"] == "native"
                server.only_hash = None
                call("unpause", child)
                serving(call, child, len(DATA))
                verify(folder / "a", DATA)
                remove(call, child)
        remove(seed, origin)
    print("PASS", backend, "to native, btih-only and btmh-only, cache key and child", flush=True)


def cached(root, v1):
    folder = root / ("cache-" + str(v1))
    meta = hybrid()
    first, second = identities(meta)
    with route(meta) as (job, url, bridge):
        uri, key = single(meta, url, v1)
        # Only the other identity knows a peer. Reuse the cached info without BEP 9.
        job.peers.add(second if v1 else first)
        path = folder / (key + ".torrent")
        old = encode({b"info": meta[b"info"]})
        with engine(folder, NATIVE) as (call, _):
            path.write_bytes(old)
            gid = call("addUri", [uri], {**LOAD, "bt-metadata-only": "true"})
            peer = connect(bridge, meta, False) if v1 else offer(bridge, meta, True, False)
            with peer as sock:
                hashes(sock, layers(DATA), (2, 0, 4, 1))
            s = wait(lambda: status(call, gid, "complete"), 8)
            assert s["btBackend"] == "native" and s["infoHash"] == key and not s.get("followedBy"), s
            assert int(s["completedLength"]) == len(encode({**meta, b"announce-list": [[url.encode()]]}))
            assert path.read_bytes() == old
    print("PASS single identity cache, only missing layer, btih", v1, flush=True)


def saved(folder, gid):
    return row(folder, "SELECT payload_blob FROM tasks JOIN task_proto_ext USING(task_id) "
                       "WHERE gid=? AND proto_ns='bt.torrent'", gid)[0]


def repair(root, mixed):
    folder = root / ("direct-" + str(mixed))
    dest = root / ("receiver-" + str(mixed))
    origin = root / ("origin-" + str(mixed))
    origin.mkdir()
    (origin / "a").write_bytes(DATA)
    port = free_port()
    with tracker() as (server, url), engine(folder, NATIVE, listen=port) as (call, _):
        meta = hybrid() if mixed else pure([DATA])
        extra = {b"comment": b"keep me", b"announce-list": [[url.encode()]],
                 b"nodes": [[b"127.0.0.1", 1]], b"x-test": [1, b"tail"]}
        full = {**meta, **extra}
        partial = {b"info": meta[b"info"], **extra}
        with engine(origin, "--bt-backend=libtorrent", "--check-integrity=true",
                    listen=server.seed_port) as (seed, _):
            upstream = add(seed, full)
            wait(lambda: seeding(seed, upstream))
            assert status(seed, upstream)["btBackend"] == "libtorrent"
            gid = add(call, partial, pause="true")
            s = wait(lambda: status(call, gid, "paused"))
            assert s["btBackend"] == "native" and len(s["files"]) == 1 and not s.get("following"), s
            assert saved(folder, gid) == encode(partial)
            call("unpause", gid)
            serving(call, gid, len(DATA))
            verify(folder / "a", DATA)
            assert saved(folder, gid) == encode(full)
            remove(seed, upstream)
        # The only origin is gone. An independent legacy recipient has only the relay.
        server.seed_port = port
        before = int(status(call, gid)["uploadLength"])
        with engine(dest, "--bt-backend=libtorrent", "--seed-time=0") as (other, _):
            download = add(other, full)
            s = wait(lambda: status(other, download, "complete"), 15)
            assert s["btBackend"] == "libtorrent", s
            verify(dest / "a", DATA)
        wait(lambda: int(status(call, gid)["uploadLength"]) >= before + len(DATA), 6)
        serving(call, gid, len(DATA))
        remove(call, gid)
    print("PASS direct proof repair, libtorrent -> native -> libtorrent, hybrid", mixed, flush=True)


def restart(root):
    folder = root / "restart"
    meta = pure([DATA, SMALL, DATA])
    tree = layers(DATA)
    with tracker() as (server, url), listener(server) as bridge:
        # Both copies of DATA must share a single proof, even with one unselected.
        meta[b"info"][b"private"] = 1
        partial = {b"info": meta[b"info"], b"piece layers": {}, b"announce": url.encode()}
        opts = {"select-file": "1", "index-out": "1=renamed.bin"}
        with engine(folder, NATIVE) as (call, _):
            gid = add(call, partial, **opts)
            with connect(bridge, meta, False) as sock:
                hashes(sock, tree, (2, 0, 4, 1), "hold")
                call("pause", gid)
                s = wait(lambda: status(call, gid, "paused"), 8)
                closed(sock)
            assert s["btBackend"] == "native" and s["completedLength"] == "0" and len(s["files"]) == 3
            assert not (folder / "renamed.bin").exists() and not (folder / "root").exists()
            call("saveSession")
        assert saved(folder, gid) == encode(partial)
        with engine(folder, NATIVE, restore=(gid,)) as (call, _):
            assert status(call, gid, "paused")["btBackend"] == "native"
            call("unpause", gid)
            with connect(bridge, meta, False) as sock:
                hashes(sock, tree, (2, 0, 4, 1))
            with source(bridge, meta, b"\xe0") as sock:
                send(sock, {0: DATA[:PIECE], 1: DATA[PIECE:2 * PIECE], 2: DATA[-7:]})
                serving(call, gid, len(DATA))
            call("pause", gid)
            s = wait(lambda: status(call, gid, "paused"))
            assert [f["selected"] for f in s["files"]] == ["true", "false", "false"]
            call("saveSession")
        verify(folder / "renamed.bin", DATA)
        assert not (folder / "root").exists()
        assert saved(folder, gid) == encode({**meta, b"announce": url.encode()})
        # Reopen the same incomplete source. The complete checkpoint must win.
        path = root / "original.torrent"
        path.write_bytes(encode(partial))
        with engine(folder, NATIVE, "--pause=true", "--select-file=1", "--index-out=1=renamed.bin",
                    "-T", str(path)) as (call, _):
            wait(lambda: call("tellWaiting", 0, 1, ["gid"]) == [{"gid": gid}])
            s = status(call, gid, "paused")
            assert s["btBackend"] == "native" and int(s["completedLength"]) == len(DATA)
            assert saved(folder, gid) == encode({**meta, b"announce": url.encode()})
            remove(call, gid)
    print("PASS proof cancellation, restart, private shared root, selection and rename", flush=True)


def invalid(root):
    folder = root / "invalid"
    meta = hybrid()
    first, second = identities(meta)
    with route(meta) as (job, url, bridge), engine(folder, NATIVE) as (call, _):
        job.peers.update((first, second))
        uri, key = single(meta, url, False)
        gid = call("addUri", [uri], ONLY)
        with connect(bridge, meta) as sock:
            assert not job.events[first]
            hashes(sock, layers(DATA), (2, 0, 4, 1), "corrupt")
            closed(sock)
        wait(lambda: job.events[first], 6)
        assert not (folder / (key + ".torrent")).exists()
        with offer(bridge, meta, True, False) as sock:
            hashes(sock, layers(DATA), (2, 0, 4, 1))
        result = wait(lambda: status(call, gid, "complete"), 8)
        assert result["infoHash"] == key and not result.get("followedBy"), result
        assert (folder / (key + ".torrent")).read_bytes() == encode(
            {**meta, b"announce-list": [[url.encode()]]})
    with tracker() as (server, url), listener(server) as bridge, engine(folder, NATIVE) as (call, _):
        missing = {b"info": meta[b"info"], b"announce": url.encode()}
        server.only_hash = second
        gid = add(call, missing)
        with connect(bridge, meta, False) as sock:
            hashes(sock, layers(DATA), (2, 0, 4, 1), "hold")
            remove(call, gid)
            closed(sock)
        assert not (folder / "a").exists()
    print("PASS corrupt proof, authenticated upgrade fallback and cancellation", flush=True)


def entrypoints(root):
    folder, cli = root / "http", root / "cli"
    src = root / "cli-seed"
    src.mkdir()
    cli.mkdir()
    (src / "a").write_bytes(DATA)
    path = root / "missing # layer.torrent"
    with tracker() as (server, url), engine(src, NATIVE, "--check-integrity=true",
                                            listen=server.seed_port) as (seed, _):
        meta = pure([DATA], url)
        gid = add(seed, meta)
        serving(seed, gid, len(DATA))
        server.torrent = encode({b"info": meta[b"info"], b"announce": url.encode()})
        path.write_bytes(server.torrent)
        cmd = [EXE, *FLAGS, NATIVE, "--seed-time=0", "--bt-stop-timeout=8",
               f"--listen-port={free_port()}", "--resume-db=state.db"]
        history = list(server.history)
        listing = subprocess.run([*cmd, "-S", path], cwd=cli, capture_output=True, timeout=8)
        assert listing.returncode == 0 and server.history == history, listing
        assert not (cli / "a").exists()
        result = subprocess.run([*cmd, "-T", path], cwd=cli, capture_output=True, timeout=20)
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert path.read_bytes() == server.torrent
        verify(cli / "a", DATA)
        with engine(folder, NATIVE, "--seed-time=0") as (call, _):
            source_url = url.removesuffix("/announce") + "/memory.torrent"
            parent = call("addUri", [source_url], {"follow-torrent": "mem", "pause-metadata": "true"})
            child, = wait(lambda: status(call, parent, "complete"))["followedBy"]
            s = wait(lambda: status(call, child, "paused"))
            assert s["btBackend"] == "native" and len(s["files"]) == 1, s
            call("unpause", child)
            s = wait(lambda: status(call, child, "complete"), 10)
            assert not s.get("followedBy") and s["following"] == parent
            assert not (folder / "memory.torrent").exists()
            verify(folder / "a", DATA)
        remove(seed, gid)
    print("PASS offline listing, CLI source unchanged, remote memory torrent, one content GID", flush=True)


def dht_only(root):
    meta = pure([DATA])
    key = digest(meta)[:20]
    with Node() as node, socket.socket() as bridge, engine(root / "dht", *settings(node)) as (call, _):
        bridge.bind(("127.0.0.1", 0))
        bridge.listen()
        bridge.settimeout(9)
        node.peers[key] = socket.inet_aton("127.0.0.1") + struct.pack("!H", bridge.getsockname()[1])
        gid = add(call, {b"info": meta[b"info"]})
        with connect(bridge, meta, False) as sock:
            assert not node.announces
            hashes(sock, layers(DATA), (2, 0, 4, 1))
        with source(bridge, meta, b"\xe0") as sock:
            send(sock, {0: DATA[:PIECE], 1: DATA[PIECE:2 * PIECE], 2: DATA[-7:]})
            s = wait(lambda: status(call, gid, "complete"), 10)
            assert s["btBackend"] == "native" and s["infoHash"] == digest(meta).hex()
        verify(root / "dht/a", DATA)
        assert {q[0] for q in node.queries} == {key}
    print("PASS DHT-only proof discovery, no premature content announce", flush=True)


def controls(root):
    missing = {b"info": hybrid()[b"info"]}
    with engine(root / "controls", NATIVE) as (call, _):
        for opts in ({}, {"bt-tracker": "ws://127.0.0.1:1/announce"}):
            gid = add(call, missing, pause="true", **opts)
            assert status(call, gid, "paused")["btBackend"] == "libtorrent"
            remove(call, gid)
    with tracker() as (server, url), listener(server) as bridge, Node() as node, \
            engine(root / "private", *settings(node)) as (call, _):
        private = pure([DATA], url)
        private[b"info"][b"private"] = 1
        gid = add(call, {b"info": private[b"info"], b"announce": url.encode()})
        with connect(bridge, private, False) as sock:
            hashes(sock, layers(DATA), (2, 0, 4, 1), "hold")
            remove(call, gid)
            closed(sock)
        assert not node.queries and not node.announces
    print("PASS unsupported proof sources and private DHT isolation", flush=True)


def web_and_legacy(root):
    folder = root / "web"
    with tracker() as (server, url), listener(server) as bridge, web_seed(payload=DATA) as web, \
            engine(folder, NATIVE, "--seed-time=0") as (call, _):
        full = {**pure([DATA], url), b"url-list": (web.url + "/object").encode()}
        partial = {k: v for k, v in full.items() if k != b"piece layers"}
        gid = add(call, partial)
        with connect(bridge, full, False) as sock:
            assert not web.gets
            server.only_hash = b""  # Content must use the original WebSeed.
            hashes(sock, layers(DATA), (2, 0, 4, 1))
        s = wait(lambda: status(call, gid, "complete"), 12)
        assert s["btBackend"] == "native" and web.gets and all(r[0] == "/object" for r in web.gets)
        verify(folder / "a", DATA)
    legacy = root / "legacy"
    with engine(legacy, NATIVE) as (call, _):
        gid = add(call, partial, pause="true")
        assert status(call, gid, "paused")["btBackend"] == "native"
        call("saveSession")
    row(legacy, "INSERT INTO task_proto_ext SELECT task_id,'bt.resume',1,X'00','' "
                "FROM tasks WHERE gid=?", gid)
    with engine(legacy, NATIVE, restore=(gid,)) as (call, _):
        assert status(call, gid, "paused")["btBackend"] == "libtorrent"
    print("PASS original WebSeed after verified proofs and legacy checkpoint ownership", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        web_and_legacy(root)
        entrypoints(root)
        dht_only(root)
        controls(root)
        restart(root)
        invalid(root)
        for backend in ("native", "libtorrent"):
            online(root, backend)
        for flag in (True, False):
            cached(root, flag)
            repair(root, flag)
