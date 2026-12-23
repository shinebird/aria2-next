"""Compare BEP 52 replies with an independent tree and a loopback libtorrent seed."""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

PROBE = Path(sys.argv[1]).resolve()
sys.argv[1:] = [sys.argv[2], "local"]

from BtBackendTest import engine, free_port, status, wait
from BtSingleFileTest import frame, read
from BtV2PayloadTest import BLOCK, sample, sha, torrent
from BtWebSeedBackendTest import add
from TorrentTest import encode

PIECE = 4 * BLOCK


def layers(data):
    leaves = [sha(data[i:i + BLOCK]) for i in range(0, len(data), BLOCK)]
    width = 1 << (len(leaves) - 1).bit_length()
    tree = [leaves + [bytes(32)] * (width - len(leaves))]
    while len(tree[-1]) > 1:
        nodes = tree[-1]
        tree.append([sha(a + b) for a, b in zip(nodes[::2], nodes[1::2])])
    return tree


def handshake(sock, meta, upgrade=False):
    raw = encode(meta[b"info"])
    prefix = sha(raw)[:20]
    key = hashlib.sha1(raw).digest() if upgrade else prefix
    sock.settimeout(8)
    sock.sendall(b"\x13BitTorrent protocol" + bytes(7) + bytes([16 if upgrade else 0])
                 + key + b"Y" * 20)
    assert read(sock, 68)[28:48] == prefix


def request(tree, fields):
    return tree[-1][0] + struct.pack("!4I", *fields)


def check(sock, tree, fields, reject=False):
    query = request(tree, fields)
    sock.sendall(frame(21, query))
    while True:
        packet = read(sock, int.from_bytes(read(sock, 4), "big"))
        if packet and packet[0] in (22, 23):
            break
    if reject:
        assert packet == b"\x17" + query, (fields, packet[:49])
    else:
        base, index, count, proof = fields
        expected = tree[base][index:index + count]
        for level in range(count.bit_length() - 1, proof + 1):
            expected.append(tree[base + level][(index >> level) ^ 1])
        assert packet == b"\x16" + query + b"".join(expected), (fields, packet[:49])
    return packet


@contextmanager
def native(folder, meta, selected, available, mode="strict", errors=0):
    (folder / "fixture.torrent").write_bytes(encode(meta))
    port = free_port()
    cmd = [PROBE, "--run_test=fixture", "--", str(port), selected, available, mode]
    with subprocess.Popen(cmd, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            limit = time.monotonic() + 8
            while True:
                try:
                    sock = socket.create_connection(("127.0.0.1", port), timeout=0.2)
                    break
                except OSError:
                    if proc.poll() is not None or time.monotonic() >= limit:
                        raise
                    time.sleep(0.01)
            with sock:
                handshake(sock, meta, b"pieces" in meta[b"info"])
                yield sock
                if mode != "cancel":
                    sock.sendall(frame(3))
            output = proc.communicate(timeout=8)[0]
            assert proc.returncode == 0 and output.count(b"disk error ") == errors, output
        except BaseException:
            if proc.poll() is None:
                proc.kill()
            print(proc.communicate()[0], flush=True)
            raise


def compare(folder, piece, size, hybrid, cases):
    data = sample(size)
    tree = layers(data)
    meta, rows = torrent([data], piece, hybrid)
    assert meta[b"info"][b"file tree"][b"a"][b""][b"pieces root"] == tree[-1][0]
    meta[b"announce"] = b"http://127.0.0.1:1/announce"
    (folder / "local-0.bin").write_bytes(data)

    def exchange(sock):
        results = []
        for fields in cases:
            base, index, count, proof = fields
            reject = base + proof >= len(tree) - 1 or index + count > len(tree[base])
            results.append(check(sock, tree, fields, reject))
        return results

    with native(folder, meta, "1", "1" * len(rows)) as sock:
        replies = exchange(sock)
    (folder / "a").write_bytes(data)
    port = free_port()
    with engine(folder, "--bt-backend=libtorrent", "--check-integrity=true",
                listen=port) as (call, _):
        gid = add(call, meta)
        state = wait(lambda: (r := status(call, gid)) and r.get("seeder") == "true" and r, 10)
        assert state["btBackend"] == "libtorrent", state
        with socket.create_connection(("127.0.0.1", port), timeout=6) as sock:
            handshake(sock, meta)
            assert replies == exchange(sock)
        call("remove", gid)
        wait(lambda: status(call, gid, "removed"), 8)
    print("PASS native/libtorrent", hybrid, size, len(cases), flush=True)


def reference(root):
    for hybrid in (False, True):
        for piece, size, cases in (
                (PIECE, 5 * PIECE + 7, [(2, 0, 2, 2), (2, 4, 4, 2), (0, 20, 4, 1),
                                        (0, 20, 4, 4), (0, 16, 8, 4), (0, 18, 2, 4),
                                        (0, 0, 2, 0), (0, 0, 2, 5), (2, 8, 2, 2), (0, 0, 2, 4)]),
                (PIECE, 2 * BLOCK + 7, [(0, 0, 4, 1), (0, 2, 2, 1), (0, 0, 2, 1), (0, 0, 2, 2)]),
                (BLOCK, 6 * BLOCK + 13, [(0, 0, 2, 2), (0, 4, 4, 2), (0, 6, 2, 2), (0, 0, 8, 0)]),
                (1024 * BLOCK, 1024 * BLOCK - 17, [(0, 0, 1024, 9), (0, 512, 512, 9),
                                                    (0, 1022, 2, 9)])):
            folder = root / f"{hybrid}-{size}"
            folder.mkdir()
            compare(folder, piece, size, hybrid, cases)


def copies(folder):
    data = sample(5 * PIECE + 7)
    tree = layers(data)
    first, second = folder / "local-0.bin", folder / "local-1.bin"
    second.write_bytes(data)
    meta, _ = torrent([data, b"", data], PIECE, True, tail=True)
    with native(folder, meta, "01", "1" * 12) as sock:
        check(sock, tree, (0, 16, 8, 4))
        check(sock, tree, (0, 0, 32, 4))
    assert not first.exists()

    # Neither copy alone is usable. Unverified pieces deliberately differ.
    first.write_bytes(data[:PIECE] + bytes(PIECE) + data[2 * PIECE:])
    second.write_bytes(bytes(PIECE) + data[PIECE:])
    with native(folder, meta, "11", "101010010101") as sock:
        check(sock, tree, (0, 0, 32, 4))
    with native(folder, meta, "01", "111111010101") as sock:
        check(sock, tree, (0, 0, 2, 4), reject=True)
        check(sock, tree, (0, 4, 2, 4))
    with native(folder, meta, "00", "1" * 12) as sock:
        check(sock, tree, (0, 20, 4, 4), reject=True)
        check(sock, tree, (2, 4, 4, 2))
        check(sock, tree, (0, 24, 2, 4))  # Fully implicit padding subtree.
    # Both roots are known, but only the short last file is selected. Pipeline
    # requests for different roots without waiting for the preceding response.
    other = sample(BLOCK + 9)
    second.write_bytes(other)
    meta, rows = torrent([data, b"", other], PIECE, True)
    with native(folder, meta, "01", "1" * len(rows)) as sock:
        short = layers(other)
        unavailable = request(tree, (0, 0, 2, 4))
        valid = request(short, (0, 0, 2, 0))
        sock.sendall(frame(21, unavailable) + frame(21, valid))
        expected = frame(23, unavailable) + frame(22, valid + b"".join(short[0]))
        assert read(sock, len(expected)) == expected
        check(sock, tree, (2, 4, 4, 2))
    print("PASS selected files, duplicate roots, virtual padding, pipeline", flush=True)


def changes(folder):
    data = sample(5 * PIECE + 7)
    tree = layers(data)
    meta, _ = torrent([data], PIECE, True)
    path = folder / "local-0.bin"
    query = (0, 0, 2, 4)
    path.write_bytes(data[:PIECE])
    with native(folder, meta, "1", "100000", mode="growing") as sock:
        check(sock, tree, query)
        check(sock, tree, (0, 0, 8, 4), reject=True)
        check(sock, tree, (2, 2, 2, 2))
    with native(folder, meta, "1", "111111", errors=3) as sock:
        check(sock, tree, query, reject=True)  # Short in strict mode.
        path.write_bytes(data)
        check(sock, tree, query)
        # Corrupt the same piece outside the requested two blocks.
        path.write_bytes(data[:PIECE - 1] + b"!" + data[PIECE:])
        check(sock, tree, query, reject=True)
        path.unlink()
        check(sock, tree, query, reject=True)
        check(sock, tree, (2, 0, 2, 2))
        path.write_bytes(data)
        check(sock, tree, query)
    # Matching v2 data must still pass the hybrid's v1 check.
    meta[b"info"][b"pieces"] = bytes(20) + meta[b"info"][b"pieces"][20:]
    with native(folder, meta, "1", "111111", errors=1) as sock:
        check(sock, tree, query, reject=True)
        check(sock, tree, (0, 4, 2, 4))
    print("PASS growing, missing, changed, restored, hybrid conflict", flush=True)


def limits(folder):
    data = sample(5 * PIECE + 7)
    tree = layers(data)
    meta, _ = torrent([data], PIECE, False)
    (folder / "local-0.bin").write_bytes(data)
    with native(folder, meta, "1", "111111") as sock:
        check(sock, [[bytes(32)]], (0, 0, 2, 4), reject=True)
        for fields in [(0, 1, 2, 0), (1, 0, 2, 0), (0, 0, 3, 1), (0, 0, 0, 0),
                       (0, 0, 2048, 0), (0, 0xffffffff, 2, 4), (32, 0, 2, 0)]:
            check(sock, tree, fields, reject=True)
        check(sock, tree, (0, 8, 8, 4))
    with native(folder, meta, "1", "111111", mode="cancel") as sock:
        sock.sendall(frame(21, request(tree, (0, 0, 32, 4))))
        try:
            assert not sock.recv(1)
        except ConnectionResetError:
            pass
    tiny = b"abc"
    with native(folder, torrent([tiny], PIECE, False)[0], "1", "1") as sock:
        check(sock, layers(tiny), (0, 0, 2, 0), reject=True)
    print("PASS rejection, recovery, cancellation", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        copies(root)
        changes(root)
        limits(root)
        reference(root)
