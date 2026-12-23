"""Independent BEP 52 fixtures for the native verifier and the libtorrent backend."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from TorrentTest import encode

BLOCK = 16384
CHECKER, EXE = (Path(arg).resolve() for arg in sys.argv[1:])


def sample(n):
    return (bytes(range(251)) * (1 + n // 251))[:n]


def sha(data):
    return hashlib.sha256(data).digest()


def tree(data, piece):
    # Materialize successive levels independently of the native streaming fold.
    nodes = [sha(data[i:i + BLOCK]) for i in range(0, len(data), BLOCK)]
    nodes.extend([bytes(32)] * ((1 << (len(nodes) - 1).bit_length()) - len(nodes)))
    level = BLOCK
    layer = None
    while len(nodes) > 1:
        if level == piece:
            layer = b"".join(nodes[:(len(data) + piece - 1) // piece])
        nodes = [sha(a + b) for a, b in zip(nodes[::2], nodes[1::2])]
        level *= 2
    return nodes[0], layer


def torrent(files, piece, hybrid, tail=False):
    paths, layers, legacy, pieces, rows = {}, {}, [], [], []
    multiple = len(files) > 1
    name = b"root" if multiple else b"a"
    for index, data in enumerate(files):
        path = bytes([97 + index])
        entry = {b"length": len(data)}
        if data:
            root, layer = tree(data, piece)
            entry[b"pieces root"] = root
            if layer:
                layers[root] = layer
        paths[path] = {b"": entry}
        gap = -len(data) % piece if index + 1 < len(files) or tail else 0
        wire = data + bytes(gap) if hybrid else data
        for offset in range(0, len(data), piece):
            chunk = wire[offset:offset + piece]
            real = min(len(data) - offset, piece)
            blocks = (min(len(data), piece) + BLOCK - 1) // BLOCK
            width = 1 << (blocks - 1).bit_length()
            rows.append((len(legacy), offset, real, len(chunk), width))
            if hybrid:
                pieces.append(hashlib.sha1(chunk).digest())
        legacy.append({b"path": [path], b"length": len(data)})
        if gap:
            legacy.append({b"path": [b".pad", str(gap).encode()], b"attr": b"p", b"length": gap})
    info = {b"name": name, b"file tree": paths, b"meta version": 2, b"piece length": piece}
    if hybrid:
        info[b"pieces"] = b"".join(pieces)
        if multiple:
            info[b"files"] = legacy
        else:
            info[b"length"] = len(files[0])
    return {b"info": info, b"piece layers": layers}, rows


def run(folder, raw, mode):
    (folder / "test.torrent").write_bytes(raw)
    p = subprocess.run([CHECKER, "--run_test=fixture", "--", mode], cwd=folder,
                       capture_output=True, text=True, timeout=20)
    assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
    return [s for s in p.stdout.splitlines() if s.startswith(("hash ", "piece "))]


def verify(folder, meta, files, rows, invalid=()):
    (folder / "data.bin").write_bytes(b"".join(files))
    raw = encode(meta[b"info"])
    v1 = hashlib.sha1(raw).hexdigest() if b"pieces" in meta[b"info"] else "-"
    piece = meta[b"info"][b"piece length"]
    size = sum(map(len, files))
    expected = [f"hash {sha(raw).hex()} {v1} {size} {piece} {len(rows)}"]
    expected.extend("piece " + " ".join(map(str, row)) + f" {int(i not in invalid)}"
                    for i, row in enumerate(rows))
    got = run(folder, encode(meta), "verify")
    assert got == expected, (got, expected)


def valid(folder):
    for hybrid in (False, True):
        for piece, size in ((BLOCK, 3), (4 * BLOCK, BLOCK + 3), (4 * BLOCK, 2 * BLOCK + 1),
                            (4 * BLOCK, 4 * BLOCK), (4 * BLOCK, 4 * BLOCK + 1),
                            (BLOCK, 6 * BLOCK + 3), (8 * BLOCK, 8 * BLOCK * 5 + 1),
                            (1024 * BLOCK, 1024 * BLOCK + 7)):
            files = [sample(size)]
            meta, rows = torrent(files, piece, hybrid)
            verify(folder, meta, files, rows)
            if size < piece:
                del meta[b"piece layers"]
                verify(folder, meta, files, rows)
        files = [sample(BLOCK + 3), b"", sample(8 * BLOCK + 7), sample(8 * BLOCK + 7)]
        for tail in ([False, True] if hybrid else [False]):
            meta, rows = torrent(files, 4 * BLOCK, hybrid, tail)
            assert len(meta[b"piece layers"]) == 1
            verify(folder, meta, files, rows)
            reference(folder, meta, files)
    print("single and multi-file layouts, shared roots, empty files and short tails passed")


def reference(folder, meta, files, code=0):
    # Compare local, already complete data. Neither a tracker nor a DHT is needed.
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        wd = Path(tmp)
        dest = wd if len(files) == 1 else wd / "root"
        dest.mkdir(exist_ok=True)
        for i, data in enumerate(files):
            (dest / chr(97 + i)).write_bytes(data)
        (wd / "check.torrent").write_bytes(encode(meta))
        # Ignore proxy settings inherited from the host for this local check.
        proxies = {"http_proxy", "https_proxy", "all_proxy", "bt_udp_socks_proxy"}
        env = {k: v for k, v in os.environ.items() if k.lower() not in proxies}
        p = subprocess.run([EXE, "--no-conf", "--bt-backend=libtorrent", "--enable-dht=false",
                            "--enable-dht6=false", "--enable-peer-exchange=false", "--bt-enable-lpd=false",
                            "--interface=127.0.0.1", "--disable-ipv6=true", "--seed-time=0",
                            "--check-integrity=true", "--stop=8", "-T", "check.torrent"],
                           cwd=wd, env=env, capture_output=True, timeout=15)
        assert p.returncode == code, (p.returncode, p.stdout, p.stderr)
        assert not (dest / ".pad").exists()
        for i, data in enumerate(files):
            assert (dest / chr(97 + i)).read_bytes() == data


def invalid(folder):
    files = [sample(8 * BLOCK + 7)]
    for hybrid in (False, True):
        meta, rows = torrent(files, 4 * BLOCK, hybrid)
        info = meta[b"info"]
        root, layer = next(iter(meta[b"piece layers"].items()))
        run(folder, encode({b"info": info}), "reject")
        for layers in ({}, [], {root: layer[:-32]}, {root: layer + bytes(32)},
                       {root: bytes(32) + layer[32:]}, {root: layer, sha(b"extra"): layer},
                       {root[1:]: layer}, {root: 1}):
            run(folder, encode({b"info": info, b"piece layers": layers}), "reject")
        raw = encode(meta)
        pair = encode(root) + encode(layer)
        run(folder, raw.replace(pair, pair + pair), "reject")
        run(folder, raw[:-1] + b"12:piece layersdee", "reject")
        run(folder, b"d4:info" + encode(info) + raw[1:], "reject")
        damaged = bytearray(files[0])
        damaged[4 * BLOCK] ^= 1
        verify(folder, meta, [damaged], rows, invalid=(1,))

    for side in ("v1", "v2"):
        files = [sample(BLOCK + 3)]
        meta, rows = torrent(files, 4 * BLOCK, True)
        info = meta[b"info"]
        if side == "v1":
            info[b"pieces"] = hashlib.sha1(b"bad").digest()
        else:
            info[b"file tree"][b"a"][b""][b"pieces root"] = sha(b"bad")
        verify(folder, meta, files, rows, invalid=(0,))
        reference(folder, meta, files, code=17)

    for piece in (0, BLOCK // 2, 3 * BLOCK, 2048 * BLOCK):
        meta, _ = torrent([b"x"], BLOCK, False)
        meta[b"info"][b"piece length"] = piece
        run(folder, encode(meta), "reject")
    run(folder, encode({b"extra": bytes(10000000), **torrent([b"x"], BLOCK, False)[0]}), "reject")
    print("invalid layers, hybrid disagreement, corrupt pieces and limits passed")


def shared_layer_limit(folder):
    # One 32 KiB layer describes 1024 identical files, 16 GiB of logical data.
    leaf = sha(bytes(BLOCK))
    root = leaf
    for _ in range(10):
        root = sha(root + root)
    file = {b"": {b"length": BLOCK * 1024, b"pieces root": root}}
    paths = {f"{i:04d}".encode(): file for i in range(1024)}
    info = {b"piece length": BLOCK, b"meta version": 2, b"name": b"root",
            b"file tree": {b"nested": paths}}
    meta = {b"info": info, b"piece layers": {root: leaf * 1024}}
    expected = [f"hash {sha(encode(info)).hex()} - {BLOCK << 20} {BLOCK} {1 << 20}",
                f"piece 1023 {1023 * BLOCK} {BLOCK} {leaf.hex()}"]
    assert run(folder, encode(meta), "layout") == expected
    paths[b"last"] = {b"": {b"length": 1, b"pieces root": sha(b"x")}}
    run(folder, encode(meta), "reject")
    print("shared layer at the piece count limit and one beyond passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        valid(Path(tmp))
        invalid(Path(tmp))
        shared_layer_limit(Path(tmp))
