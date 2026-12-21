"""CLI checks for offline inspection. No tracker, peers or payload files required."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile


def encode(value):
    if isinstance(value, int):
        return b"i%de" % value
    if isinstance(value, bytes):
        return b"%d:" % len(value) + value
    if isinstance(value, list):
        return b"l" + b"".join(map(encode, value)) + b"e"
    return b"d" + b"".join(encode(k) + encode(value[k]) for k in sorted(value)) + b"e"


def write_torrent(path, info):
    data = encode(info)
    path.write_bytes(b"d4:info" + data + b"e")
    return data


def main(exe, enabled, root):
    fixtures = root / "metadata"
    fixtures.mkdir()
    work = root / "empty"
    work.mkdir()

    def run(*args, code=0):
        result = subprocess.run([exe, "--no-conf", "--resume-db=unused.db", *args],
                                cwd=work, capture_output=True, timeout=15)
        assert result.returncode == code, (args, result)
        assert not list(work.iterdir()), (args, list(work.iterdir()))
        if code:
            assert result.stderr, args
        return result.stdout.decode("utf-8").replace("\r\n", "\n")

    version = run("--version")
    assert ("BitTorrent" in version) == enabled
    one = fixtures / "one.torrent"
    single = {b"name": b"one.bin", b"length": 3, b"piece length": 16384,
              b"pieces": hashlib.sha1(b"abc").digest()}
    raw = write_torrent(one, single)
    hash_paths = (fixtures / "dir#1" / "one.torrent", fixtures / "one#2.TORRENT")
    hash_paths[0].parent.mkdir()
    for path in hash_paths:
        path.write_bytes(one.read_bytes())
    run("-S", "http://127.0.0.1:1/remote.torrent", code=28)
    run("-S", "http://127.0.0.1:1/remote.torrent?q=1", code=28)
    run("-S", "http://127.0.0.1:1/remote.torrent#part", code=28)
    run("-S", "magnet:?xt=urn:btih:" + "12" * 20, code=28)
    if not enabled:
        run("-T", one, code=28)
        run(one, code=28)
        run("--show-files=false", "-T", one, code=28)
        run("-S", "-T", one, code=28)
        run("--show-files", one, code=28)
        for path in hash_paths:
            run("-S", path, code=28)
        return

    listing = run("-S", "-T", one)
    assert "Info Hash: " + hashlib.sha1(raw).hexdigest() in listing, listing
    assert "Name: one.bin\n" in listing and "1|./one.bin\n   |3B" in listing, listing
    assert run("--show-files", one) == listing
    for path in hash_paths:
        assert run("-S", path) == listing
    assert run("--show-files=true", "--torrent-file=" + str(one)) == listing
    assert run("--enable-rpc", "-S", one) == listing
    no_ext = fixtures / "no extension"
    no_ext.write_bytes(one.read_bytes())
    assert run("-S", "-T", no_ext) == listing

    multiple = fixtures / "中文 文件.TORRENT"
    data = b"x" * 16383 + b"abc"
    hashes = b"".join(hashlib.sha1(data[i:i + 16384]).digest() for i in (0, 16384))
    info = {b"name": b"root", b"piece length": 16384, b"pieces": hashes,
            b"files": [{b"length": 16383, b"path": [b"a.bin"]},
                       {b"length": 3, b"path": [b"sub", "图片.bin".encode()]}]}
    raw = write_torrent(multiple, info)
    files = run("-S", multiple)
    assert "Info Hash: " + hashlib.sha1(raw).hexdigest() in files, files
    assert "Piece Length: 16384B\nThe Number of Pieces: 2\nTotal Length: 16386B" in files
    assert "1|./root/a.bin\n   |16383B" in files, files
    assert "2|./root/sub/图片.bin\n   |3B" in files, files
    assert run("-S", one, multiple) == listing + files
    run("-S", one, "http://127.0.0.1:1/file", code=28)
    run("-S", "-T", one, multiple, code=28)

    # The one-byte padding aligns the second real file to the next piece.
    info[b"files"].insert(1, {b"attr": b"p", b"length": 1, b"path": [b".pad", b"1"]})
    info[b"pieces"] = hashlib.sha1(data[:-3] + b"\0").digest() + single[b"pieces"]
    write_torrent(multiple, info)
    padded = run("-S", multiple)
    assert "Total Length: 16386B\n" in padded and ".pad" not in padded, padded
    assert "2|./root/sub/图片.bin\n   |3B" in padded, padded

    v2 = {b"name": b"one.bin", b"piece length": 16384, b"meta version": 2,
          b"file tree": {b"one.bin": {b"": {b"length": 3,
                         b"pieces root": hashlib.sha256(b"abc").digest()}}}}
    for meta in (v2, {**v2, **single}):
        raw = write_torrent(one, meta)
        output = run("-S", one)
        assert "Info Hash v2: " + hashlib.sha256(raw).hexdigest() in output, output
        assert ("Info Hash: " + hashlib.sha1(raw).hexdigest() in output) == (meta != v2)
        assert "1|./one.bin" in output, output

    missing = fixtures / "missing.torrent"
    run("-S", missing, code=15)
    run("-S", "-T", missing, code=28)
    for bad, code in [(b"", 25), (b"not a torrent", 25), (b"de", 26),
                      (b"d4:infodee", 26), (b"l" * 150 + b"e" * 150, 25)]:
        one.write_bytes(bad)
        run("-S", one, code=code)
    with one.open("wb") as stream:
        stream.truncate(10_000_001)
    run("-S", one, code=26)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        main(Path(sys.argv[1]).resolve(), sys.argv[2] == "1", Path(directory))
