"""Single-source BEP 19 engine tests. Every endpoint is on loopback."""
import base64
import hashlib
import http.server
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import threading

from BitTorrentTransferTest import ARIA, EXE, Tracker, client, free_port, wait
from BtBackendTest import FLAGS, NATIVE, checkpoint, engine, status, verify
from BtHttpsTrackerTest import certificate
from BtResumeTest import row, seeding
from BtWebSeedTest import FILE, origin
from TorrentTest import encode

PIECE = 16384
BATCH = 256 * 1024
NAME = "original # 100%.bin"
DATA = random.Random(6582).randbytes(2 * BATCH + 7)


def info(data=DATA, size=PIECE, name=NAME):
    return {b"name": name.encode(), b"length": len(data), b"piece length": size,
            b"pieces": b"".join(hashlib.sha1(data[i:i + size]).digest()
                                 for i in range(0, len(data), size))}


def add(call, meta, links=(), **opts):
    return call("addTorrent", base64.b64encode(encode(meta)).decode(), list(links), opts)


def source(server, **kw):
    return {b"info": info(server.payload, **kw), b"url-list": (server.url + "/base/").encode()}


def ranges(server):
    return [bounds for _, bounds, _ in server.gets]


def interval(start, end):
    return f"bytes={start}-{end - 1}"


def completed(call, gid, size=len(DATA)):
    state = wait(lambda: status(call, gid, "complete"), 12)
    assert state["btBackend"] == "native", state
    assert int(state["completedLength"]) == int(state["files"][0]["completedLength"]) == size
    assert not state["bittorrent"]["announceList"]


def admission(root):
    folder = root / "admission"
    with engine(folder, *NATIVE) as (call, _):
        url = b"http://127.0.0.1:1/base/"
        for i, (kind, expected) in enumerate([
                ("valid", "native"), ("duplicate", "native"), ("private", "libtorrent"),
                ("multi", "native"), ("httpseeds", "libtorrent"),
                ("invalid", "libtorrent"), ("ftp", "libtorrent"), ("two", "libtorrent"),
                ("credentials", "libtorrent"), ("fragment", "libtorrent"),
                ("escaped", "native"), ("mixed-invalid", "libtorrent")]):
            meta = {b"info": info(name=f"case{i}"), b"url-list": url}
            links = []
            if kind == "duplicate":
                meta[b"url-list"] = [url, url]
                links = [url.decode()]
            if kind == "two":
                links = [url.decode() + "extra"]
            if kind == "private":
                meta[b"info"][b"private"] = 1
            if kind == "multi":
                length = meta[b"info"].pop(b"length")
                meta[b"info"][b"files"] = [{b"path": [b"file"], b"length": length}]
            if kind == "fragment":
                meta[b"url-list"] = url + b"file#part"
            if kind == "escaped":
                meta[b"url-list"] = url + b"file%23part"
            if kind == "mixed-invalid":
                meta[b"url-list"] = [url + b"file%23part", url + b"file#part"]
            if kind == "invalid":
                meta[b"url-list"] = b"http://127.0.0.1:0/"
            if kind == "ftp":
                meta[b"url-list"] = b"ftp://127.0.0.1/file"
            if kind == "credentials":
                meta[b"url-list"] = b"http://user:pass@127.0.0.1:1/file"
            if kind == "httpseeds":
                meta[b"httpseeds"] = [url]
            gid = add(call, meta, links, pause="true")
            assert status(call, gid, "paused")["btBackend"] == expected, kind
            call("remove", gid)
    # Inspect only paused tasks. No discovery traffic is needed to decide ownership.
    for i, extra in enumerate([["--enable-dht=true", "--dht-entry-point=127.0.0.1:1",
                                "--dht-file-path=dht.dat"],
                               ["--enable-dht6=true", "--dht-entry-point6=[::1]:1",
                                "--dht-file-path6=dht6.dat"],
                               ["--bt-enable-lpd=true"]]):
        with engine(root / f"mixed{i}", *NATIVE, *extra) as (call, _):
            gid = add(call, {b"info": info(), b"url-list": url}, pause="true")
            assert status(call, gid, "paused")["btBackend"] == "libtorrent"
            call("remove", gid)
    print("PASS single-source admission and fallbacks", flush=True)


def rename(root):
    folder = root / "collision"
    folder.mkdir()
    original = folder / NAME
    original.write_bytes(b"keep")
    with origin(payload=DATA) as s:
        path = folder / "local #1.torrent"
        path.write_bytes(encode(source(s)))
        result = subprocess.run([EXE, *FLAGS, *NATIVE, "--auto-file-renaming=true", "--stop=10",
                                 f"--listen-port={free_port()}", "--resume-db=state.db", path],
                                cwd=folder, capture_output=True, timeout=18)
        assert result.returncode == 0, (result.stdout[-600:], result.stderr[-600:])
        assert original.read_bytes() == b"keep"
        renamed, = [p for p in folder.glob("*.bin") if p != original]
        verify(renamed, DATA)
        assert len(s.gets) == 3 and all(p == FILE for p, _, _ in s.gets)
    print("PASS CLI auto-renaming preserves the original remote path", flush=True)


def reads(root):
    folder = root / "read"
    with origin(lambda i: "corrupt" if i == 0 else "good", payload=DATA) as s, \
            engine(folder, *NATIVE) as (call, _):
        gid = add(call, source(s), **{"index-out": "1=local.bin"})
        completed(call, gid)
        verify(folder / "local.bin", DATA)
        assert not (folder / NAME).exists()
        assert all(p == FILE for p, _, _ in s.gets)
        assert s.connections == 1
        assert ranges(s) == [interval(0, BATCH), interval(PIECE, 2 * PIECE),
                             interval(BATCH, 2 * BATCH), interval(2 * BATCH, len(DATA))], ranges(s)
    folder = root / "large"
    with origin("chunks", "::1", payload=DATA) as s, engine(folder, *NATIVE) as (call, _):
        gid = add(call, {b"info": info(size=2 * BATCH)}, [s.url + "/file%23data"])
        completed(call, gid)
        verify(folder / NAME, DATA)
        assert s.connections == 1 and all(p == "/file%23data" for p, _, _ in s.gets)
        assert ranges(s) == [interval(0, BATCH), interval(BATCH, 2 * BATCH),
                             interval(2 * BATCH, len(DATA))]
    print("PASS coalescing, selective repair, short tail, large piece and RPC source", flush=True)


def rejected(root):
    for case in ("corrupt", "ignored", "redirect", "body"):
        folder = root / ("reject-" + case)
        with origin(case, payload=DATA) as s, engine(folder, *NATIVE, "--bt-stop-timeout=2") as (call, proc):
            gid = add(call, source(s))
            result = wait(lambda: (v := call("tellStatus", gid))["status"] == "error" and v, 7)
            assert result["btBackend"] == "native"
            if case == "corrupt":
                assert ranges(s) == [interval(0, BATCH), interval(PIECE, 2 * PIECE),
                                     interval(PIECE, 2 * PIECE)], ranges(s)
                assert int(result["completedLength"]) == PIECE
                verify(folder / NAME, DATA[:PIECE])
            else:
                assert not int(result["completedLength"]) and len(s.gets) == 1
                assert not (folder / NAME).exists()
                if case == "body":
                    assert s.stalled.is_set() and result["errorCode"] == "2", result
            call("shutdown")
            assert proc.wait(10) == int(result["errorCode"]), result
    print("PASS retry cap, unverified bytes discarded, redirect and timeout", flush=True)


def resume(root):
    folder = root / "resume"
    with origin(lambda i: "body" if i == 1 else "good", payload=DATA) as s:
        with engine(folder, *NATIVE) as (call, _):
            gid = add(call, {b"info": info()}, [s.url + "/base/"], **{"index-out": "1=local.bin"})
            assert s.stalled.wait(6), call("tellStatus", gid)
            state = status(call, gid)
            assert state["btBackend"] == "native" and int(state["completedLength"]) == BATCH
            assert call("getPeers", gid) == []
            call("pause", gid)
            assert int(wait(lambda: status(call, gid, "paused"), 4)["completedLength"]) == BATCH
            assert checkpoint(folder)[:2] == (gid, BATCH)
            call("saveSession")
        s.release.set()
        path = folder / "local.bin"
        verify(path, DATA[:BATCH])
        with path.open("r+b") as out:
            out.seek(PIECE)
            out.write(bytes([DATA[PIECE] ^ 1]))
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            assert status(call, gid, "paused")["btBackend"] == "native"
            call("unpause", gid)
            completed(call, gid)
        assert ranges(s)[2:] == [interval(PIECE, 2 * PIECE), interval(BATCH, 2 * BATCH),
                                 interval(2 * BATCH, len(DATA))], ranges(s)
        assert all(path == FILE for path, _, _ in s.gets)
        verify(folder / "local.bin", DATA)
    print("PASS pause, RPC URL persistence, sparse recheck and recovery", flush=True)


def limits(root):
    for key in ("max-download-limit", "max-bt-download-limit", "max-overall-download-limit"):
        folder = root / key
        with origin(payload=DATA) as s, engine(folder, *NATIVE, f"--{key}=1") as (call, _):
            gid = add(call, source(s))
            wait(lambda: int(status(call, gid)["completedLength"]) == PIECE, 5)
            assert ranges(s) == [interval(0, PIECE)], ranges(s)
            if key == "max-download-limit":
                call("remove", gid)
                wait(lambda: status(call, gid, "removed"), 4)
                assert len(s.gets) == 1
            else:
                call("changeGlobalOption", {key: "0"})
                completed(call, gid)
                verify(folder / NAME, DATA)
    print("PASS task, BT and global pacing, live limit release and removal", flush=True)


def legacy(root):
    folder = root / "legacy"
    with origin("headers", payload=DATA) as s:
        with engine(folder, *NATIVE) as (call, _):
            gid = add(call, source(s))
            assert s.stalled.wait(5)
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            call("saveSession")
        row(folder, "INSERT INTO task_proto_ext SELECT task_id,'bt.resume',1,X'00','' "
                    "FROM tasks WHERE gid=?", gid)
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            assert status(call, gid, "paused")["btBackend"] == "libtorrent"
        assert len(s.gets) == 1
    print("PASS paused legacy checkpoint ownership", flush=True)


def fetch_from_seed(root, port, label, metadata=None, files=None):
    # Only the receiving aria2c sees this tracker. It returns the known native
    # listener directly. Its metainfo contains no HTTP fallback.
    with http.server.HTTPServer(("127.0.0.1", 0), Tracker) as tracker:
        tracker.seed_port = port
        tracker.ready = threading.Event()
        folder = root / label
        folder.mkdir()
        torrent = folder / "from-seed.torrent"
        url = f"http://127.0.0.1:{tracker.server_port}/announce"
        torrent.write_bytes(encode({b"info": metadata or info(), b"announce": url.encode()}))
        thread = threading.Thread(target=tracker.serve_forever, args=(.05,), daemon=True)
        thread.start()
        try:
            result = subprocess.run(client(ARIA, "--stop=15", "-T", torrent), cwd=folder,
                                    capture_output=True, timeout=24)
            assert result.returncode == 0, (result.stdout[-800:], result.stderr[-800:])
            for name, data in (files or {NAME: DATA}).items():
                verify(folder / name, data)
        finally:
            tracker.shutdown()
            thread.join()


def seed(root):
    port = free_port()
    folder = root / "seed"
    # engine supplies --seed-ratio=0. Omit seed-time for unlimited seeding.
    with engine(folder, "--bt-backend=native", listen=port) as (call, _):
        with origin(payload=DATA) as s:
            meta = source(s)
            gid = add(call, meta)
            wait(lambda: seeding(call, gid), 8)
            assert len(s.gets) == 3
        verify(folder / NAME, DATA)
        assert status(call, gid)["btBackend"] == "native"
        if sys.argv[2] != "local":
            fetch_from_seed(root, port, "recipient")
            wait(lambda: int(status(call, gid)["uploadLength"]) >= len(DATA), 5)
        assert seeding(call, gid)
        call("remove", gid)
        wait(lambda: status(call, gid, "removed"), 5)

    local = root / "local"
    local.mkdir()
    (local / NAME).write_bytes(DATA)
    with origin(payload=DATA) as s, engine(local, "--bt-backend=native",
                                         "--check-integrity=true", "--bt-hash-check-seed=true",
                                         listen=port) as (call, _):
        gid = add(call, source(s))
        wait(lambda: seeding(call, gid), 8)
        assert status(call, gid)["btBackend"] == "native"
        if sys.argv[2] != "local":
            fetch_from_seed(root, port, "local-recipient")
        assert not s.gets and seeding(call, gid)
        call("remove", gid)
        wait(lambda: status(call, gid, "removed"), 5)
    print("PASS download-to-seed handoff, local verified seed, no WebSeed dependency", flush=True)


def encrypted(root):
    pair = certificate(root, "trusted", "DNS:localhost")
    folder = root / "https"
    with origin(host="localhost", pair=pair, payload=DATA) as s, \
            engine(folder, *NATIVE, f"--ca-certificate={pair[0]}", "--tls-split-client-hello=64",
                   "--tls-split-mode=record", "--http-user=fixture", "--http-passwd=fixture",
                   "--header=Cookie: secret=1", "--header=X-Download: secret") as (call, _):
        gid = add(call, source(s))
        completed(call, gid)
        verify(folder / NAME, DATA)
        assert s.names == ["localhost"] and s.records == [64]
        assert all(key not in headers for _, _, headers in s.gets
                   for key in ("Cookie", "Authorization", "Proxy-Authorization", "X-Download"))
    with origin(pair=pair, payload=DATA) as s, \
            engine(root / "mismatch", *NATIVE, f"--ca-certificate={pair[0]}") as (call, proc):
        gid = add(call, source(s))
        result = wait(lambda: (v := call("tellStatus", gid))["status"] == "error" and v, 8)
        assert result["btBackend"] == "native" and not s.gets and s.connections == 1
        call("shutdown")
        assert proc.wait(10) == int(result["errorCode"])
    print("PASS HTTPS verification, SNI, split handshake and header isolation", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("These interop fixtures require Python assertions")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        admission(root)
        rename(root)
        reads(root)
        rejected(root)
        resume(root)
        limits(root)
        legacy(root)
        seed(root)
        if not shutil.which("openssl"):
            raise SystemExit(77)
        encrypted(root)
