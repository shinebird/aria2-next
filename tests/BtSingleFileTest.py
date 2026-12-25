"""Independent loopback v1 seed and optional reference aria2c interoperability."""
import hashlib
import http.server
from pathlib import Path
import random
import socket
import struct
import subprocess
import sys
import tempfile
import threading

from TorrentTest import encode

CLIENT = Path(sys.argv[1]).resolve()
BLOCK = 16 * 1024
WINDOW = 16


def metadata(folder, data, size, announce=None, multi=False):
    info = {b"name": b"source.bin", b"length": len(data), b"piece length": size,
            b"pieces": b"".join(hashlib.sha1(data[i:i + size]).digest()
                                 for i in range(0, len(data), size))}
    if multi:
        info[b"files"] = [{b"length": info.pop(b"length"), b"path": [b"one.bin"]}]
    torrent = {b"info": info}
    if announce:
        torrent[b"announce"] = announce.encode()
    (folder / "test.torrent").write_bytes(encode(torrent))
    return hashlib.sha1(encode(info)).digest()


def launch(folder, port, mode):
    return subprocess.Popen([CLIENT, "--run_test=localFile", "--", str(port), mode],
                            cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def finish(proc, expected=None, error=None):
    output = proc.communicate(timeout=30)[0]
    if error is not None:
        assert proc.returncode and b"COMMITTED " not in output, output
        assert error in output, output
    else:
        assert proc.returncode == 0 and output.count(b"COMMITTED ") == 1, output
        fields = output.split(b"COMMITTED ")[1].splitlines()[0]
        assert tuple(map(int, fields.split())) == expected, output


def read(sock, n):
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError("Client closed before expected frame")
        data.extend(part)
    return bytes(data)


def frame(mid, body=b""):
    return struct.pack("!IB", len(body) + 1, mid) + body


def request(sock):
    while True:
        size, mid, index, offset, length = struct.unpack("!IBIII", read(sock, 17))
        if (size, mid) == (13, 8):
            continue
        assert (size, mid) == (13, 6), (size, mid)
        return index, offset, length


def send_piece(sock, index, offset, payload):
    sock.sendall(frame(7, struct.pack("!II", index, offset) + payload))


def serve(sock, digest, data, piece_size, case):
    sock.settimeout(12)
    hello = read(sock, 68)
    assert hello[:20] == b"\x13BitTorrent protocol" and hello[28:48] == digest
    count = (len(data) + piece_size - 1) // piece_size
    prefix = hello[:20] + bytes(8) + digest + b"R" * 20
    bits = bytearray([0xff] * ((count + 7) // 8))
    if count % 8:
        bits[-1] = (0xff << (8 - count % 8)) & 0xff
    if case == "have":
        sock.sendall(prefix + frame(4, struct.pack("!I", 0)))
    else:
        sock.sendall(prefix + frame(5, bits))
    assert read(sock, 5) == frame(2)
    sock.sendall(bytes(4) + frame(1))
    for piece in range(count):
        content = data[piece * piece_size:(piece + 1) * piece_size]
        if case == "have" and piece:
            sock.sendall(frame(4, struct.pack("!I", piece)))
        failures = {("retry", 0): 1, ("retry-twice", 1): 2, ("corrupt", 0): 3}.get((case, piece), 0)
        for attempt in range(min(3, failures + 1)):
            missing = {off: min(BLOCK, len(content) - off) for off in range(0, len(content), BLOCK)}
            while missing:
                # Read a complete window, then return its blocks in reverse order.
                batch = []
                for _ in range(min(WINDOW, len(missing))):
                    index, off, length = request(sock)
                    expected = missing.pop(off)
                    assert index == piece and expected == length
                    batch.append((off, length))
                if case == "disconnect":
                    return
                if case == "wrong":
                    send_piece(sock, piece + 1, 0, content[:BLOCK])
                    return
                if case == "unrequested":
                    send_piece(sock, piece, WINDOW * BLOCK, content[WINDOW * BLOCK:(WINDOW + 1) * BLOCK])
                    return
                if case == "offset":
                    send_piece(sock, piece, 1, content[1:BLOCK + 1])
                    return
                if case == "bad-tail" and piece == count - 1:
                    send_piece(sock, piece, 0, content[:-1])
                    return
                if case == "choke" and piece == 0:
                    off, length = batch.pop()
                    send_piece(sock, piece, off, content[off:off + length])
                    sock.sendall(frame(0) + bytes(4) + frame(1))
                    assert [request(sock) for _ in batch] == [(piece, o, n) for o, n in batch]
                for off, length in reversed(batch):
                    part = content[off:off + length]
                    if off == 0 and attempt < failures:
                        part = bytes([part[0] ^ 1]) + part[1:]
                    send_piece(sock, piece, off, part)
                    if case == "duplicate" and off == BLOCK:
                        send_piece(sock, piece, off, part)
        if case in ("corrupt", "cancel-write") or (case == "write" and piece == 1):
            return


def local(root, case):
    folder = root / case
    folder.mkdir()
    size = (32 if case in ("window", "unrequested") else 2) * BLOCK
    length = {"short": 3, "exact": size, "many": 9 * size + 3}.get(case, size * 2 + 3)
    data = random.Random(642).randbytes(length)
    peak = min(WINDOW, (min(size, length) + BLOCK - 1) // BLOCK)
    retries = {"retry": 1, "retry-twice": 2}.get(case, 0)
    digest = metadata(folder, data, size, multi=(case == "multi"))
    mode = case if case in ("write", "sync", "cancel-write", "cancel-sync") else "normal"
    errors = {"write": b"injected write failure", "sync": b"injected sync failure",
              "corrupt": b"retry limit", "wrong": b"Piece does not match",
              "offset": b"Invalid piece block offset", "bad-tail": b"Piece does not match",
              "unrequested": b"Unrequested piece block",
              "multi": b"single-file", "disconnect": b"peer closed",
              "cancel-write": b"operation aborted", "cancel-sync": b"operation aborted"}
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(12)
        proc = launch(folder, listener.getsockname()[1], mode)
        try:
            if case != "multi":
                with listener.accept()[0] as sock:
                    serve(sock, digest, data, size, case)
                    # Keep the peer alive until the client settles, except for the EOF test.
                    if case == "disconnect":
                        sock.shutdown(socket.SHUT_WR)
                    finish(proc, (length, retries, peak), errors.get(case))
            else:
                finish(proc, error=errors[case])
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
    path = folder / "result.bin"
    if case == "multi":
        assert not path.exists()
    else:
        expected = length
        if case in ("wrong", "corrupt", "disconnect", "offset", "unrequested"):
            expected = 0
        elif case in ("write", "cancel-write"):
            expected = size
        elif case == "bad-tail":
            expected = 2 * size
        assert path.read_bytes() == data[:expected], case
    print("PASS", case, flush=True)


def reference(root):
    from BitTorrentTransferTest import Tracker, seeder

    src = root / "seed"
    src.mkdir()
    data = random.Random(643).randbytes(2 * 1024 * 1024 + 3)
    (src / "source.bin").write_bytes(data)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Tracker) as tracker:
        worker = threading.Thread(target=tracker.serve_forever, daemon=True)
        worker.start()
        try:
            metadata(root, data, 32 * BLOCK, f"http://127.0.0.1:{tracker.server_port}/announce")
            with seeder(src, root / "test.torrent", tracker):
                proc = launch(root, tracker.seed_port, "normal")
                try:
                    finish(proc, (len(data), 0, WINDOW))
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait()
        finally:
            tracker.shutdown()
            worker.join()
    assert (root / "result.bin").read_bytes() == data
    print("PASS aria2c", len(data), "bytes", "sha256", hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("These interop fixtures require Python assertions")
    with tempfile.TemporaryDirectory() as tmp:
        if sys.argv[2] == "local":
            for scenario in ("short", "exact", "many", "window", "have", "duplicate", "choke",
                             "retry", "retry-twice", "corrupt", "wrong", "offset", "unrequested", "bad-tail",
                             "disconnect", "write", "sync", "cancel-write", "cancel-sync", "multi"):
                local(Path(tmp), scenario)
        else:
            reference(Path(tmp))
