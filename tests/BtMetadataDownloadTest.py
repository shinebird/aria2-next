"""BEP 9 over loopback, with independent framing and optional aria2c interop."""
from contextlib import ExitStack, contextmanager
import hashlib
import http.server
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time

from BtSingleFileTest import BLOCK, CLIENT, frame, read
from TorrentTest import encode

LIMIT = 10_000_000
PAYLOAD = b"abc"


def info_bytes(length):
    info = {b"name": b"sample", b"length": len(PAYLOAD), b"piece length": BLOCK,
            b"pieces": hashlib.sha1(PAYLOAD).digest(), b"extra": b""}
    # A binary field outside the standard keys must survive byte for byte.
    size = length - len(encode(info))
    size -= len(str(size)) - 1
    info[b"extra"] = (bytes(range(256)) * ((size + 255) // 256))[:size]
    raw = encode(info)
    assert len(raw) == length
    return raw


@contextmanager
def download(root, info, endpoints, *, window=8, budget=2 * LIMIT, timeout=5000, cancel=0,
             error=None, peak=None, received=None):
    args = [CLIENT, "--run_test=localMetadata", "--", hashlib.sha1(info).hexdigest(),
            str(window), str(budget), str(timeout), str(cancel), *endpoints]
    work = root / "client"
    work.mkdir(exist_ok=True)
    proc = subprocess.Popen(args, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        yield
        out = proc.communicate(timeout=15)[0].decode(errors="replace")
        assert proc.returncode == 0 and "PEAK " in out, out
        if error:
            assert error in out and "TORRENT " not in out, out
        else:
            raw = b"d4:info" + info + b"e"
            assert f"TORRENT {len(raw)} {hashlib.sha256(raw).hexdigest()}" in out, out
        if received is not None:
            assert f"RECEIVED {received}" in out.splitlines(), out
        if peak is not None:
            assert f"PEAK {peak} {min(budget, LIMIT)}" in out, out
        assert not list(work.iterdir())
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()


def extension(number, header, block=b""):
    return frame(20, bytes([number]) + encode(header) + block)


def expect(sock, packet):
    actual = read(sock, len(packet))
    assert actual == packet, (actual, packet)


def message(kind, index, number=1):
    return extension(number, {b"msg_type": kind, b"piece": index})


def data(info, index, *, total=None, block=None):
    if block is None:
        block = info[index * BLOCK:(index + 1) * BLOCK]
    return extension(1, {b"msg_type": 1, b"piece": index,
                         b"total_size": len(info) if total is None else total}, block)


def serve(sock, info, mode, window, peer_id=b"7" * 20):
    sock.settimeout(8)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    hello = read(sock, 68)
    assert hello[:20] == b"\x13BitTorrent protocol" and hello[25] & 16
    assert hello[28:48] == hashlib.sha1(info).digest()
    assert hello[48:] == peer_id
    if mode == "silent":
        assert not sock.recv(1)
        return
    if mode == "legacy":
        sock.sendall(hello[:20] + bytes(8) + hello[28:48] + b"R" * 20)
        return
    sock.sendall(hello[:48] + b"R" * 20)
    expect(sock, extension(0, {b"m": {b"ut_metadata": 1}}))

    remote = 43
    hello = {b"m": {b"ut_metadata": remote}}
    if mode not in ("unknown-size", "unannounced-oversize"):
        hello[b"metadata_size"] = LIMIT - 7 if mode == "oversize" else len(info)
    sock.sendall(extension(0, hello))
    if mode in ("oversize", "budget"):
        assert not sock.recv(1)
        return
    count = (len(info) + BLOCK - 1) // BLOCK
    sent = 0
    outstanding = []
    while sent < count or outstanding:
        while sent < count and len(outstanding) < window:
            expect(sock, message(0, sent, remote))
            outstanding.append(sent)
            sent += 1
            if mode == "unannounced-oversize":
                sock.sendall(data(info, 0, total=LIMIT - 7))
                return
            if mode == "unknown-size" and sent == 1:
                assert not select.select([sock], [], [], .05)[0]
                break
        if mode == "reject":
            sock.sendall(message(2, 0))
            return
        if mode == "drop":
            sock.sendall(data(info, 0))
            return
        if mode == "disable":
            sock.sendall(extension(0, {b"m": {b"ut_metadata": 0}}))
            return
        if mode == "unsolicited":
            sock.sendall(data(info, sent))
            return
        if mode == "inconsistent":
            sock.sendall(data(info, 0, total=len(info) + 1))
            return
        if mode == "duplicate":
            sock.sendall(data(info, 0) * 2)
            return
        if mode == "short":
            sock.sendall(data(info, 0, block=info[:BLOCK - 1]))
            return
        if mode == "cancel":
            assert not sock.recv(1)
            return
        if mode == "noise":
            start = time.monotonic()
            while time.monotonic() - start < 4:
                try:
                    sock.sendall(bytes(4) + extension(1, {b"msg_type": 9}))
                    if select.select([sock], [], [], .04)[0]:
                        assert not sock.recv(1)
                        return
                except ConnectionError:
                    return
            raise AssertionError("Unrelated messages kept metadata requests alive")
        if mode == "remap":
            remote = 91
            sock.sendall(extension(0, {b"m": {b"ut_metadata": remote}})
                         + extension(1, {b"msg_type": 7}) + message(2, 0, 43) + message(0, 7))
            expect(sock, message(2, 7, remote))
            mode = "normal"
        if mode == "paced":
            time.sleep(.25)
        index = outstanding.pop()
        if mode == "corrupt" and index == 0:
            sock.sendall(data(info, 0, block=b"!" + info[1:BLOCK]))
        else:
            sock.sendall(data(info, index))


def scenario(root, info, *modes, ipv6=False, **options):
    with ExitStack() as stack:
        peers, endpoints = [], []
        for mode in modes:
            if mode == "repeat":
                endpoints.append(endpoints[-1])
                continue
            v6 = ipv6 and not peers
            listener = stack.enter_context(socket.socket(socket.AF_INET6 if v6 else socket.AF_INET))
            listener.bind(("::1" if v6 else "127.0.0.1", 0))
            listener.listen()
            listener.settimeout(10)
            endpoints.append(f"{6 if v6 else 4}:{listener.getsockname()[1]}")
            peers.append((listener, mode))
        with download(root, info, endpoints, **options):
            for listener, mode in peers:
                if mode == "unused":
                    continue
                with listener.accept()[0] as sock:
                    serve(sock, info, mode, min(4, options.get("window", 8)))
        for listener, _ in peers:
            assert not select.select([listener], [], [], 0)[0], modes
    print("PASS", modes, len(info), "IPv6" if ipv6 else "IPv4", flush=True)


def local(root):
    info = info_bytes(6 * BLOCK + 3)
    scenario(root, info, "remap", peak=4, received=len(info))
    scenario(root, info, "unknown-size", window=2, peak=2)
    scenario(root, info_bytes(BLOCK), "normal", budget=BLOCK + 8, peak=1)
    scenario(root, info, "budget", budget=len(info) + 7, error="Invalid metadata size", peak=0)
    scenario(root, info, "oversize", error="Invalid metadata size", peak=0)
    scenario(root, info, "unannounced-oversize", error="Invalid metadata size", peak=1)
    scenario(root, info, "legacy", "repeat", "reject", "drop", "normal", "unused", peak=4)
    scenario(root, info, "reject", "reject", "reject", "reject", "unused", error="request rejected")
    scenario(root, info, "short", "unsolicited", "inconsistent", "normal")
    scenario(root, info, "disable", "corrupt", "duplicate", "normal")
    scenario(root, info, "corrupt", error="info-hash mismatch", received=len(info))
    scenario(root, b"d4:name3:bade", "normal", error="Invalid metadata torrent")
    multi = encode({b"name": b"multi", b"files": [{b"length": 1, b"path": [b"a"]},
                                                {b"length": 2, b"path": [b"b"]}],
                    b"piece length": BLOCK, b"pieces": hashlib.sha1(PAYLOAD).digest()})
    scenario(root, multi, "normal", peak=1)
    scenario(root, info, "noise", error="Metadata peer timed out", timeout=650)
    scenario(root, info, "silent", "normal", timeout=850)
    # Total time exceeds the deadline, but every block arrives before its own deadline.
    scenario(root, info, "paced", timeout=1200)
    scenario(root, info, "silent", "unused", cancel=650, error="CANCELLED", peak=0, received=0)
    scenario(root, info, "cancel", "unused", cancel=650, error="CANCELLED", peak=4)
    if socket.has_ipv6:
        try:
            with socket.socket(socket.AF_INET6) as probe:
                probe.bind(("::1", 0))
        except OSError:
            print("IPv6 loopback unavailable")
        else:
            scenario(root, info, "normal", ipv6=True, window=1, peak=1)
    scenario(root, info_bytes(LIMIT - 8), "normal", peak=4)


def reference(root):
    from BitTorrentTransferTest import Tracker, seeder

    src = root / "seed"
    src.mkdir()
    (src / "sample").write_bytes(PAYLOAD)
    info = info_bytes(2 * BLOCK + 1)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Tracker) as tracker:
        thread = threading.Thread(target=tracker.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{tracker.server_port}/announce".encode()
            path = root / "sample.torrent"
            path.write_bytes(b"d8:announce" + encode(url) + b"4:info" + info + b"e")
            with seeder(src, path, tracker):
                with download(root, info, [f"4:{tracker.seed_port}"]):
                    pass
        finally:
            tracker.shutdown()
            thread.join()
    print("PASS aria2c", len(info), "bytes", "info-hash", hashlib.sha1(info).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("These interop fixtures require Python assertions")
    with tempfile.TemporaryDirectory() as tmp:
        (local if sys.argv[2] == "local" else reference)(Path(tmp))
