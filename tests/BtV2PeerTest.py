"""BEP 52 peer wire interoperability on loopback. No public discovery services."""
import hashlib
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

# Existing process fixtures take the downloader as their first argument.
PROBE = Path(sys.argv[1]).resolve()
sys.argv[1:] = [sys.argv[2], "local"]

from BtBackendTest import engine, free_port, status, wait
from BtSingleFileTest import frame, read
from BtV2PayloadTest import BLOCK, sample, sha, torrent
from BtWebSeedBackendTest import add
from TorrentTest import encode

PIECE = 4 * BLOCK
DATA = sample(31 * BLOCK) + b"the-end"
LAYERS = [[sha(DATA[i:i + BLOCK]) for i in range(0, len(DATA), BLOCK)]]
while len(LAYERS[-1]) > 1:
    previous = LAYERS[-1]
    LAYERS.append([sha(a + b) for a, b in zip(previous[::2], previous[1::2])])
ROOT = LAYERS[-1][0]


def command(meta, port, mode):
    raw = encode(meta[b"info"])
    v1 = hashlib.sha1(raw).hexdigest() if b"pieces" in meta[b"info"] else "-"
    assert meta[b"info"][b"file tree"][b"a"][b""][b"pieces root"] == ROOT
    return [PROBE, "--run_test=fixture", "--", str(port), sha(raw).hex(), v1, ROOT.hex(),
            LAYERS[2][-1].hex(), mode]


def reference(root):
    for hybrid in (False, True):
        folder = root / ("hybrid" if hybrid else "pure")
        folder.mkdir()
        (folder / "a").write_bytes(DATA)
        meta = torrent([DATA], PIECE, hybrid)[0]
        meta[b"announce"] = b"http://127.0.0.1:1/announce"
        port = free_port()
        with engine(folder, "--bt-backend=libtorrent", "--check-integrity=true",
                    listen=port) as (call, _):
            gid = add(call, meta)
            s = wait(lambda: (r := status(call, gid)) and r.get("seeder") == "true" and r, 10)
            assert s["btBackend"] == "libtorrent", s
            for mode in (("upgrade", "direct") if hybrid else ("direct",)):
                proc = subprocess.run(command(meta, port, mode), cwd=folder, capture_output=True,
                                      timeout=12)
                assert proc.returncode == 0, (mode, proc.stdout, proc.stderr)
            call("remove", gid)
            wait(lambda: status(call, gid, "removed"), 6)
        print("PASS libtorrent", folder.name, "proofs, reject and short tail", flush=True)


def query(base, index, count, proof):
    return ROOT + struct.pack("!4I", base, index, count, proof)


def serve(sock, meta, case):
    sock.settimeout(5)
    hello = read(sock, 68)
    prefix = sha(encode(meta[b"info"]))[:20]
    assert hello[:20] == b"\x13BitTorrent protocol" and hello[28:48] == prefix
    assert not hello[27] & 0x10
    reply = hello[:20] + bytes(8) + prefix + b"X" * 20 + frame(5, b"\xff")
    fields = query(2, 6, 2, 2)
    # The last pair of pieces needs two left siblings, nearest first.
    hashes = b"".join(LAYERS[2][6:8] + [LAYERS[3][2], LAYERS[4][0]])
    packet = frame(22, fields + hashes)
    if case == "unsolicited":
        sock.sendall(reply + packet)
        return
    sock.sendall(reply[:33])
    sock.sendall(reply[33:])
    assert read(sock, 53) == frame(21, fields)
    if case == "cancel":
        return
    invalid = {
        "wrong-sibling": frame(22, fields + hashes[:-1] + bytes([hashes[-1] ^ 1])),
        "wrong-base": frame(22, fields + hashes[32:64] + hashes[:32] + hashes[64:]),
        "wrong-range": frame(22, query(2, 4, 2, 2) + hashes),
        "wrong-reject": frame(23, query(2, 4, 2, 2)),
        "wrong-root": frame(22, bytes(32) + fields[32:] + hashes),
        "missing": frame(22, fields + hashes[:-32]),
        "extra": frame(22, fields + hashes + bytes(32)),
        "duplicate": packet * 2,
    }
    if case in invalid:
        sock.sendall(invalid[case])
        return
    assert case == "direct"
    sock.sendall(packet[:52])
    sock.sendall(packet[52:54])
    sock.sendall(packet[54:])
    blocks = query(0, 12, 4, 4)
    assert read(sock, 53) == frame(21, blocks)
    proof = LAYERS[0][12:16] + [LAYERS[2][2], LAYERS[3][0], LAYERS[4][1]]
    sock.sendall(frame(22, blocks + b"".join(proof)))
    tail = query(0, 28, 4, 1)
    assert read(sock, 53) == frame(21, tail)
    sock.sendall(frame(22, tail + b"".join(LAYERS[0][28:])))
    unknown = bytes([fields[0] ^ 1]) + fields[1:]
    assert read(sock, 53) == frame(21, unknown)
    sock.sendall(frame(23, unknown))
    assert read(sock, 53) == frame(21, fields)
    sock.sendall(packet)
    assert read(sock, 5) == frame(2)
    sock.sendall(frame(1))
    header = struct.pack("!II", 7, 3 * BLOCK)
    assert read(sock, 17) == frame(6, header + struct.pack("!I", 7))
    sock.sendall(frame(7, header + DATA[-7:]))


def independent(root):
    meta = torrent([DATA], PIECE, False)[0]
    for case in ("direct", "wrong-sibling", "wrong-base", "wrong-range", "wrong-reject",
                 "wrong-root", "missing", "extra", "duplicate", "unsolicited", "cancel"):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(5)
            mode = case if case in ("direct", "duplicate", "unsolicited", "cancel") else "invalid"
            args = command(meta, listener.getsockname()[1], mode)
            with subprocess.Popen(args, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
                try:
                    sock, _ = listener.accept()
                    with sock:
                        serve(sock, meta, case)
                        out, _ = proc.communicate(timeout=5)
                        assert proc.returncode == 0, (case, out)
                finally:
                    if proc.poll() is None:
                        proc.kill()
        print("PASS independent", case, flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        independent(Path(tmp))
        reference(Path(tmp))
