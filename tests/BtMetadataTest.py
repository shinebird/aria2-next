"""Magnet metadata, native content ownership and remote manifests on loopback."""
from pathlib import Path
import sys
import tempfile
import urllib.parse

from BitTorrentTransferTest import BODY, DATA, TAIL, encode, free_port, seeder, torrent, wait
from BtBackendTest import NATIVE, checkpoint, engine, row, source, status, verify
from BtContinueTest import block, pair, peer, serving, tracker
from BtResumeTest import seeding


def magnet(digest, *trackers):
    return "magnet:?xt=urn:btih:" + digest + "".join("&tr=" + urllib.parse.quote(t, safe="") for t in trackers)


def child_of(call, parent, digest, backend):
    meta = wait(lambda: status(call, parent, "complete"))
    child, = meta["followedBy"]
    content = wait(lambda: status(call, child, "paused"))
    assert child != parent and content["following"] == parent and content["infoHash"] == digest, content
    assert content["btBackend"] == backend, content
    return child


def cached(root):
    folder = root / "cached"
    with source(folder) as job:
        digest = job.digest.hex()
        cache = folder / (digest + ".torrent")
        # Only the original URI supplies a tracker. The checkpoint stores the unmodified torrent.
        raw = job.prefix.with_suffix(".torrent").read_bytes()
        cache.write_bytes(b"d4:info" + raw.split(b"4:info", 1)[1])
        uri = magnet(digest, job.url, job.url)

        def check(call):
            s = wait(lambda: status(call, gid, "paused"))
            assert s["btBackend"] == "native" and s["infoHash"] == digest, s
            assert not s.get("following") and not s.get("followedBy")
            assert s["bittorrent"]["announceList"] == [[job.url]], s
            assert checkpoint(folder)[0] == gid and not job.events

        with engine(folder, *NATIVE) as (call, _):
            gid = call("addUri", [uri], {"bt-load-saved-metadata": "true", "pause": "true"})
            check(call)
        cache.unlink()
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            check(call)
            call("unpause", gid)
            final = wait(lambda: status(call, gid, "complete"))
            assert final["btBackend"] == "native" and not final.get("followedBy")
            verify(folder / "source.bin", job.data)
        print("cached magnet restored URI tracker without cache", flush=True)


def legacy(root):
    folder = root / "legacy"
    with source(folder) as job:
        digest = job.digest.hex()
        cache = folder / (digest + ".torrent")
        cache.write_bytes(job.prefix.with_suffix(".torrent").read_bytes())
        with engine(folder, *NATIVE) as (call, _):
            gid = call("addUri", [magnet(digest, job.url)], {"bt-load-saved-metadata": "true", "pause": "true"})
            assert wait(lambda: status(call, gid, "paused"))["btBackend"] == "native"
        # Even a damaged libtorrent checkpoint takes precedence over native.
        row(folder, "INSERT INTO task_proto_ext SELECT task_id,'bt.resume',1,X'00','' "
                    "FROM tasks WHERE gid=?", gid)
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            s = wait(lambda: status(call, gid, "paused"))
            assert s["btBackend"] == "libtorrent" and s["infoHash"] == digest, s
            assert not job.events
        print("magnet retained legacy resume ownership", flush=True)


def sources(root):
    folder = root / "sources"
    with source(folder) as job:
        digest = job.digest.hex()
        cache = folder / (digest + ".torrent")
        raw = job.prefix.with_suffix(".torrent").read_bytes()
        a, b, c, excluded, extra = [job.url + "&tag=" + tag for tag in "abcde"]
        tiers = [[a.encode(), b.encode()], [c.encode()]]
        cache.write_bytes(raw.replace(b"4:info", b"13:announce-list" + encode(tiers) + b"4:info", 1))
        uri = magnet(digest, a, excluded, extra, extra)
        opts = {"bt-load-saved-metadata": "true", "pause": "true", "bt-exclude-tracker": excluded}
        with engine(folder, *NATIVE) as (call, _):
            def paused(url, backend):
                gid = call("addUri", [url], opts)
                s = wait(lambda: status(call, gid, "paused"))
                assert s["btBackend"] == backend and s["infoHash"] == digest, s
                call("remove", gid)
                wait(lambda: status(call, gid, "removed"))
                return s

            s = paused(uri, "native")
            assert s["bittorrent"]["announceList"] == [[a, b], [c], [extra]], s
            s = paused(uri + "&ws=" + urllib.parse.quote(job.url, safe=""), "native")
            assert s["files"] and s["bittorrent"]["announceList"] == [[a, b], [c], [extra]], s
            paused(uri + "&x.pe=127.0.0.1:1", "libtorrent")
            cache.write_bytes(torrent("different", BODY, job.url)[0])
            assert not paused(uri, "native")["files"]
            paused(uri + "&ws=" + urllib.parse.quote(job.url, safe=""), "libtorrent")
            paused(uri + "&x.pe=127.0.0.1:1", "libtorrent")
            paused(magnet(digest, "wss://127.0.0.1:1/announce"), "libtorrent")
            paused(magnet(digest), "libtorrent")
            paused(uri + "&xt=urn:btmh:1220" + "ab" * 32, "libtorrent")
            assert not job.events
        print("tier order, exclusions, unsupported sources and cache miss", flush=True)


def remote(root):
    folder = root / "remote"
    with source(folder) as job, tracker() as (server, url), engine(folder, *NATIVE, "--pause-metadata=true") as (call, _):
        server.torrent = job.prefix.with_suffix(".torrent").read_bytes()
        for mode in ("false", "true", "mem"):
            name = mode + ".torrent"
            parent = call("addUri", [url.removesuffix("/announce") + "/" + name], {"follow-torrent": mode})
            meta = wait(lambda: status(call, parent, "complete"))
            assert (folder / name).exists() == (mode != "mem")
            if mode == "false":
                assert not meta.get("followedBy")
            else:
                child = child_of(call, parent, job.digest.hex(), "native")
                if mode == "true":
                    call("remove", child)
                    wait(lambda: status(call, child, "removed"))
                else:
                    call("unpause", child)
                    wait(lambda: status(call, child, "complete"))
                    verify(folder / "source.bin", job.data)
        print("remote torrent false, true and mem", flush=True)


def online(root, mode):
    folder = root / mode
    src = folder / "seed"
    (src / "sample/sub").mkdir(parents=True)
    (src / "sample/first.dat").write_bytes(DATA)
    (src / "sample/sub/tail.dat").write_bytes(TAIL)
    with tracker() as (server, url):
        raw, digest = torrent("sample", BODY, url, True)
        path = src / "sample.torrent"
        path.write_bytes(raw)
        uri = magnet(digest, url)
        listen = free_port()
        if mode == "range":
            lo, hi = pair()
            listen = f"{lo}-{hi}"
        seed = mode in ("range", "fixed", "legacy")
        args = ["--bt-backend=native", "--seed-time=1" if seed else "--seed-time=0", "--pause-metadata=true"]
        with engine(folder, *args, listen=listen) as (call, _):
            with seeder(src, path, server):
                if mode == "legacy":
                    # Keep the regression for a legacy session occupying the only port.
                    prior = call("addUri", [uri], {"bt-backend": "libtorrent", "bt-metadata-only": "true"})
                    assert wait(lambda: status(call, prior, "complete"))["btBackend"] == "libtorrent"
                if mode == "only":
                    opts = {"bt-metadata-only": "true", "bt-save-metadata": "true"}
                    for cached in ("false", "true"):
                        opts["bt-load-saved-metadata"] = cached
                        gid = call("addUri", [uri], opts)
                        s = wait(lambda: status(call, gid, "complete"))
                        if cached == "false":
                            assert s["btBackend"] == "native", s
                            before = list(server.history)
                        else:
                            assert server.history == before
                        assert not s.get("followedBy") and not (folder / "sample").exists()
                        assert (folder / (digest + ".torrent")).is_file()
                    print("metadata only, online and cached", flush=True)
                    return
                opts = {} if seed else {"select-file": "2", "index-out": "2=selected.bin"}
                parent = call("addUri", [uri], opts)
                backend = "libtorrent" if mode == "legacy" else "native"
                child = child_of(call, parent, digest, backend)
                assert call("tellStatus", parent, ["btBackend"]) == {"btBackend": "native"}
                assert not (folder / "sample").exists() and not (folder / "selected.bin").exists()
                if not seed:
                    # A native parent never acquires the fixed listen port.
                    call("changeOption", child, {"seed-time": "1"})
                    assert call("getOption", child)["seed-time"] == "1"
                    call("changeOption", child, {"seed-time": "0"})
                    assert status(call, child, "paused")["btBackend"] == "native"
                call("unpause", child)
                if seed:
                    wait(lambda: seeding(call, child))
                else:
                    wait(lambda: status(call, child, "complete"))
                    verify(folder / "selected.bin", TAIL)
                    assert not (folder / "sample").exists()
            if mode in ("range", "fixed"):
                serving(call, child, len(BODY))
                port = hi if mode == "range" else listen
                assert any(r[0] == port and r[3] == "completed" for r in server.history)
                with peer(port, digest) as sock:
                    block(sock, BODY)
            if seed:
                call("remove", child)
                wait(lambda: status(call, child, "removed"))
        if seed:
            # A seeder may still have pending disk writes. Verify after shutdown.
            verify(folder / "sample/first.dat", DATA)
            verify(folder / "sample/sub/tail.dat", TAIL)
        print("online magnet", mode, "native to", backend, flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cached(root)
        legacy(root)
        sources(root)
        remote(root)
        if sys.argv[2] != "local":
            for mode in ("only", "selected", "fixed", "range", "legacy"):
                online(root, mode)
