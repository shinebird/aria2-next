"""Exchange DHT routing files and KRPC queries with aria2c on isolated loopback nodes."""
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

from BitTorrentTransferTest import ARIA, EXE, free_port, stop
from TorrentTest import encode


def check_file(path, local, remote, packed):
    raw = path.read_bytes()
    assert raw[:8] == bytes.fromhex("a1a2020000000003") and raw[24:44] == local, raw
    assert int.from_bytes(raw[48:52], "big") == 1 and len(raw) == 112, raw
    assert raw[56] == len(packed) and raw[64:64 + len(packed)] == packed, raw
    assert raw[88:108] == remote, raw


def exchange(family, host):
    v6 = family == socket.AF_INET6
    addr = socket.inet_pton(family, host)

    def packed(port):
        return addr + port.to_bytes(2, "big")

    with tempfile.TemporaryDirectory() as tmp, socket.socket(family, socket.SOCK_DGRAM) as probe:
        root = Path(tmp)
        probe.bind((host, 0))
        with socket.socket(family, socket.SOCK_DGRAM) as a, socket.socket(family, socket.SOCK_DGRAM) as b:
            a.bind((host, 0))
            b.bind((host, 0))
            native, reference = a.getsockname()[1], b.getsockname()[1]
        files = [root / "one.dat", root / "two.dat"]
        ids = [b"N" * 20, b"A" * 20]
        for path, local in zip(files, ids):
            # Both implementations start from a v2 file, then read the other's v3 snapshot.
            path.write_bytes(bytes.fromhex("a1a2020000000002") + int(time.time()).to_bytes(4, "big")
                             + bytes(12) + local + bytes(12))
        seq = 0

        def query(method, **args):
            nonlocal seq
            seq += 1
            tx = b"x\0" + seq.to_bytes(2, "big")
            body = {k.encode(): v for k, v in args.items()}
            probe.sendto(encode({b"a": {b"id": b"R" * 20, **body}, b"q": method, b"ro": 1,
                                 b"t": tx, b"y": b"q"}), (host, native))
            end = time.monotonic() + 0.35
            while time.monotonic() < end:
                probe.settimeout(end - time.monotonic())
                reply, sender = probe.recvfrom(4096)
                assert sender[:2] == (host, native) and len(reply) <= 1024
                if b"1:t4:" + tx in reply:
                    assert b"2:id20:" + ids[0] in reply, reply
                    return reply
            raise TimeoutError

        def wait(method, expected, **args):
            end = time.monotonic() + 6
            while time.monotonic() < end:
                assert node.poll() is None, node.stdout.read()
                try:
                    if expected in query(method, **args):
                        return
                except (TimeoutError, ConnectionResetError, ConnectionRefusedError):
                    pass
                time.sleep(0.1)
            raise AssertionError((method, expected))

        for stage in range(2):
            finish = root / "finish"
            finish.unlink(missing_ok=True)
            node = subprocess.Popen([EXE, "--run_test=aria2Peer", "--", host, str(native),
                                     files[0].name], cwd=root, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT)
            aria = None
            try:
                wait(b"ping", b"1:y1:r")
                target = b"H" * 20
                r = query(b"get_peers", info_hash=target)
                assert b"6:values" not in r, r
                token = re.search(rb"5:token(\d+):", r)
                key = r[token.end():token.end() + int(token[1])]
                port = probe.getsockname()[1]
                query(b"announce_peer", info_hash=target, token=key, port=1, implied_port=1)
                assert packed(port) in query(b"get_peers", info_hash=target)
                opts = (["--enable-dht=false", "--enable-dht6=true", "--dht-listen-addr6=::1",
                         f"--dht-entry-point6=[::1]:{native}", f"--dht-file-path6={files[1].name}",
                         "--dht-file-path=unused.dat"] if v6 else
                        ["--enable-dht=true", "--enable-dht6=false",
                         f"--dht-entry-point=127.0.0.1:{native}", f"--dht-file-path={files[1].name}",
                         "--dht-file-path6=unused.dat"])
                aria = subprocess.Popen([ARIA, "--no-conf", "--disable-ipv6=false",
                                         "--bt-enable-lpd=false", "--enable-peer-exchange=false",
                                         "--bt-metadata-only=true", *opts, f"--listen-port={free_port()}",
                                         f"--dht-listen-port={reference}", "--stop=3",
                                         "--console-log-level=warn", "--summary-interval=0",
                                         "magnet:?xt=urn:btih:" + "ac" * 20],
                                        cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                wait(b"find_node", ids[1] + packed(reference), target=ids[1])
                output = aria.communicate(timeout=10)[0]
                finish.touch()
                result = node.communicate(timeout=6)[0]
                assert node.returncode == 0, (result, output)
                check_file(files[0], ids[0], ids[1], packed(reference))
                check_file(files[1], ids[1], ids[0], packed(native))
                print(host, "v2" if not stage else "swapped v3", "both endpoints confirmed", flush=True)
            finally:
                for proc in (node, aria):
                    if proc is not None and proc.poll() is None:
                        stop(proc)
            files.reverse()
            ids.reverse()
            native, reference = reference, native


if __name__ == "__main__":
    exchange(socket.AF_INET, "127.0.0.1")
    exchange(socket.AF_INET6, "::1")
