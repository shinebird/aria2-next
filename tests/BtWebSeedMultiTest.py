"""Native BEP 19 multi-file downloads. Only loopback origins and peers."""
from pathlib import Path
import shutil
import sys
import tempfile

from BitTorrentTransferTest import free_port, wait
from BtBackendTest import NATIVE, checkpoint, engine, many_info, status, verify
from BtContinueTest import block, peer, serving
from BtHttpsTrackerTest import certificate
from BtWebSeedBackendTest import DATA, PIECE, add, fetch_from_seed, interval
from BtWebSeedTest import origin

ROOT = "bundle #1"
NAMES = ["one #.bin", "sub/a 100%.bin", "sub/tail.bin"]
PARTS = [DATA[:12000], DATA[12000:47001], DATA[47001:56042]]
A, B, C = ["/files/bundle%20%231/" + p for p in ("one%20%23.bin", "sub/a%20100%25.bin",
                                               "sub/tail.bin")]
FILES = dict(zip((A, B, C), PARTS))
ALL = [(path, interval(0, len(data))) for path, data in FILES.items()]
# Piece 1 belongs entirely to the skipped middle member.
SPARSE = [ALL[0], (B, interval(0, 4384)), (B, interval(20768, 35001)), ALL[2]]


def bundle(count=3):
    _, info = many_info(PARTS[:count])
    info[b"name"] = ROOT.encode()
    for entry, name in zip(info[b"files"], NAMES):
        entry[b"path"] = name.encode().split(b"/")
    return info


def requests(server):
    return [(path, bounds) for path, bounds, _ in server.gets]


def completed(call, gid, lengths):
    final = wait(lambda: status(call, gid, "complete"), 12)
    assert final["btBackend"] == "native", final
    assert int(final["totalLength"]) == int(final["completedLength"]) == sum(lengths)
    files = call("getFiles", gid)
    assert [int(f["completedLength"]) for f in files] == lengths, files
    return [Path(f["path"]) for f in files]


def admission(root):
    base = b"http://127.0.0.1:1/files"
    with engine(root / "admission", *NATIVE) as (call, _):
        for case in ("fragment", "mixed", "mirror", "private", "tracker", "component"):
            info = bundle()
            info[b"name"] = case.encode()
            meta = {b"info": info, b"url-list": base}
            if case == "fragment":
                meta[b"url-list"] = base + b"#part"
            if case == "mixed":
                meta[b"url-list"] = [base + b"%23part", base + b"#part"]
            if case == "mirror":
                meta[b"url-list"] = [base, base + b"/mirror"]
            if case == "private":
                info[b"private"] = 1
            if case == "tracker":
                meta[b"announce"] = b"http://127.0.0.1:1/announce"
            if case == "component":
                info[b"files"][1][b"path"] = [b"sub/file.bin"]
            gid = add(call, meta, pause="true")
            expected = "native" if case in ("mirror", "tracker") else "libtorrent"
            assert status(call, gid, "paused")["btBackend"] == expected, case
            call("remove", gid)
    print("PASS original URL, ambiguous paths, private fallback and mixed sources", flush=True)


def reads(root):
    folder = root / "read"
    with origin(payload=FILES) as s, engine(folder, *NATIVE) as (call, _):
        url = s.url + "/files"
        gid = add(call, {b"info": bundle(), b"url-list": [url.encode()]}, [url],
                  **{"index-out": "2=local.bin"})
        completed(call, gid, list(map(len, PARTS)))
        for name, data in zip(NAMES, PARTS):
            verify(folder / ("local.bin" if name == NAMES[1] else ROOT + "/" + name), data)
        assert not (folder / ROOT / NAMES[1]).exists()
        assert requests(s) == ALL, requests(s)
        assert s.connections == 1

    folder = root / "one"
    original = folder / ROOT / NAMES[0]
    original.parent.mkdir(parents=True)
    original.write_bytes(b"keep")
    with origin("chunks", "::1", payload=FILES) as s, \
            engine(folder, *NATIVE, "--auto-file-renaming=true") as (call, _):
        gid = add(call, {b"info": bundle(1), b"url-list": (s.url + "/files/").encode()})
        path, = completed(call, gid, [len(PARTS[0])])
        verify(original, b"keep")
        verify(folder / path, PARTS[0])
        assert requests(s) == ALL[:1], requests(s)
    print("PASS original paths, member ranges, index-out, one-member directory and IPv6", flush=True)


def selection(root):
    for selected in ("1", "1,3"):
        folder = root / selected
        middle = folder / ROOT / NAMES[1]
        if selected == "1,3":
            middle.parent.mkdir(parents=True)
            middle.write_bytes(b"untouched")
            stamp = middle.stat().st_mtime_ns
        with origin(payload=FILES) as s, engine(folder, *NATIVE, "--allow-overwrite=true") as (call, _):
            gid = add(call, {b"info": bundle()}, [s.url + "/files"], **{"select-file": selected})
            tail = folder / ROOT / NAMES[2]
            completed(call, gid, [12000, 0, 9041 if selected == "1,3" else 0])
            verify(folder / ROOT / NAMES[0], PARTS[0])
            if selected == "1":
                assert requests(s) == SPARSE[:2], requests(s)
                assert not middle.exists() and not tail.exists()
            else:
                assert requests(s) == SPARSE, requests(s)
                verify(tail, PARTS[2])
                verify(middle, b"untouched")
                assert middle.stat().st_mtime_ns == stamp
    print("PASS first and noncontiguous selection, exact boundaries and skipped members", flush=True)


def padding(root):
    folder = root / "pad"
    # Leading gap, empty file, a virtual piece and trailing padding.
    _, info = many_info([17, PARTS[0], b"", 4367, PIECE, b"tail", 51])
    payload = {"/files/many/1": PARTS[0], "/files/many/5": b"tail"}
    with origin(payload=payload) as s, engine(folder, *NATIVE) as (call, _):
        gid = add(call, {b"info": info, b"url-list": (s.url + "/files").encode()},
                  **{"index-out": "3=last.bin"})
        completed(call, gid, [12000, 0, 4])
        assert requests(s) == [(k, interval(0, len(v))) for k, v in payload.items()], requests(s)
        verify(folder / "many/1", PARTS[0])
        verify(folder / "many/2", b"")
        verify(folder / "last.bin", b"tail")
        assert not (folder / "many/.pad").exists()
    print("PASS empty member, virtual padding, short tail and visible slots", flush=True)


def repair(root):
    for persistent in (False, True):
        folder = root / f"repair-{persistent}"

        def fault(i):
            return "corrupt" if i == 0 or (persistent and i in (2, 4)) else "good"

        with origin(fault, payload=FILES) as s, engine(folder, *NATIVE) as (call, proc):
            gid = add(call, {b"info": bundle(), b"url-list": (s.url + "/files").encode()})
            if persistent:
                result = wait(lambda: (v := call("tellStatus", gid))["status"] == "error" and v, 8)
                assert result["btBackend"] == "native" and result["completedLength"] == "0"
                assert requests(s) == ALL[:2] + SPARSE[:2] * 2, requests(s)
                assert not (folder / ROOT).exists()
                call("shutdown")
                assert proc.wait(10) == int(result["errorCode"])
            else:
                completed(call, gid, list(map(len, PARTS)))
                assert requests(s) == ALL[:2] + SPARSE[:2] + ALL[2:], requests(s)
                for name, data in zip(NAMES, PARTS):
                    verify(folder / ROOT / name, data)
    print("PASS cross-file repair, neighbouring bytes retained and two-retry limit", flush=True)


def resume(root):
    folder = root / "resume"
    with origin(lambda i: "body" if i == 2 else "good", payload=FILES) as s:
        with engine(folder, *NATIVE) as (call, _):
            gid = add(call, {b"info": bundle()}, [s.url + "/files"], **{"index-out": "2=local.bin"})
            assert s.stalled.wait(6), call("tellStatus", gid)
            assert int(status(call, gid)["completedLength"]) == 2 * PIECE
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            assert checkpoint(folder)[:2] == (gid, 2 * PIECE)
            call("saveSession")
        s.release.set()
        verify(folder / "local.bin", PARTS[1][:20768])
        verify(folder / ROOT / NAMES[0], PARTS[0])
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            paused = status(call, gid, "paused")
            assert paused["btBackend"] == "native" and int(paused["completedLength"]) == 2 * PIECE
            call("unpause", gid)
            completed(call, gid, list(map(len, PARTS)))
            verify(folder / "local.bin", PARTS[1])
            verify(folder / ROOT / NAMES[2], PARTS[2])
        assert requests(s) == ALL + SPARSE[2:], requests(s)

    with origin("headers", payload=FILES) as s, engine(root / "cancel", *NATIVE) as (call, _):
        gid = add(call, {b"info": bundle()}, [s.url + "/files"])
        assert s.stalled.wait(6)
        call("remove", gid)
        wait(lambda: status(call, gid, "removed"), 4)
        assert requests(s) == ALL[:1]
        assert not (root / "cancel" / ROOT).exists()
    print("PASS pause mid-batch, saved progress, member-relative restart and removal", flush=True)


def partial(root):
    folder = root / "partial"
    port = free_port()
    with origin(payload=FILES) as s:
        for restart in (False, True):
            with engine(folder, "--bt-backend=native", listen=port,
                        restore=(gid,) if restart else ()) as (call, _):
                if restart:
                    call("unpause", gid)
                else:
                    gid = add(call, {b"info": bundle()}, [s.url + "/files"], **{"select-file": "1,3"})
                serving(call, gid, 12000 + 9041)
                # Pieces 0 and 2 lost skipped bytes, only the short tail is uploadable.
                with peer(port, status(call, gid)["infoHash"], bits=b"\x10") as sock:
                    block(sock, b"".join(PARTS), 3)
                assert not (folder / ROOT / NAMES[1]).exists()
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"), 5)
                call("saveSession")
        # The final piece can be rechecked locally. Both boundaries must be fetched again.
        assert requests(s) == SPARSE + SPARSE[:3] + [(C, interval(0, 2151))], requests(s)
    print("PASS partial seed bitmap, verified upload and boundary-only recheck", flush=True)


def seed(root):
    folder = root / "seed"
    port = free_port()
    with engine(folder, "--bt-backend=native", listen=port) as (call, _):
        info = bundle()
        with origin(payload=FILES) as s:
            gid = add(call, {b"info": info, b"url-list": (s.url + "/files/").encode()},
                      **{"index-out": "2=local.bin"})
            serving(call, gid, sum(map(len, PARTS)))
            assert requests(s) == ALL
        with peer(port, status(call, gid)["infoHash"], bits=b"\xf0") as sock:
            block(sock, b"".join(PARTS), 0)
        if sys.argv[2] != "local":
            files = {ROOT + "/" + k: v for k, v in zip(NAMES, PARTS)}
            fetch_from_seed(root, port, "recipient", info, files)
        call("remove", gid)
        wait(lambda: status(call, gid, "removed"), 5)
    print("PASS multi-file seed after closing HTTP origin", flush=True)


def encrypted(root):
    pair = certificate(root, "trusted", "DNS:localhost")
    with origin(host="localhost", pair=pair, payload=FILES) as s, \
            engine(root / "https", *NATIVE, f"--ca-certificate={pair[0]}",
                   "--tls-split-client-hello=64", "--tls-split-mode=record") as (call, _):
        gid = add(call, {b"info": bundle(), b"url-list": (s.url + "/files").encode()})
        completed(call, gid, list(map(len, PARTS)))
        assert s.names == ["localhost"] and s.records == [64] and requests(s) == ALL
    print("PASS HTTPS certificate, split handshake and connection reuse", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("These interop fixtures require Python assertions")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        admission(root)
        reads(root)
        selection(root)
        padding(root)
        repair(root)
        resume(root)
        partial(root)
        seed(root)
        if not shutil.which("openssl"):
            raise SystemExit(77)
        encrypted(root)
