"""Exercise a read-only native KRPC client against aria2c on IPv4 and IPv6 loopback."""
import socket
import subprocess
import tempfile

from BitTorrentTransferTest import ARIA, EXE, free_port, stop


def exchange(family, host):
    v6 = family == socket.AF_INET6
    with tempfile.TemporaryDirectory() as root, socket.socket(family, socket.SOCK_DGRAM) as entry:
        entry.bind((host, 0))
        bootstrap = entry.getsockname()[1]
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.bind((host, 0))
            port = probe.getsockname()[1]
        options = (["--enable-dht=false", "--enable-dht6=true", "--dht-listen-addr6=::1",
                    f"--dht-entry-point6=[::1]:{bootstrap}"] if v6 else
                   ["--enable-dht=true", "--enable-dht6=false",
                    f"--dht-entry-point=127.0.0.1:{bootstrap}"])
        args = [ARIA, "--no-conf", "--disable-ipv6=false", "--bt-enable-lpd=false",
                "--enable-peer-exchange=false", "--bt-metadata-only=true", *options,
                "--dht-file-path=d4.dat", "--dht-file-path6=d6.dat",
                f"--listen-port={free_port()}", f"--dht-listen-port={port}",
                "--stop=25", "--console-log-level=warn", "--summary-interval=0",
                "magnet:?xt=urn:btih:" + "ac" * 20]
        proc = subprocess.Popen(args, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            # Wait for the reference node to bind. Never bootstrap from the public DHT.
            entry.settimeout(6)
            data, sender = entry.recvfrom(2048)
            assert sender[:2] == (host, port) and b"1:q4:ping" in data, (sender, data)
            result = subprocess.run([EXE, "--run_test=aria2Peer", "--", host, str(port)],
                                    cwd=root, capture_output=True, timeout=22)
            print(result.stdout.decode(errors="replace"), flush=True)
            assert result.returncode == 0 and b"DHT " in result.stdout, result
        except Exception:
            stop(proc)
            print(proc.stdout.read().decode(errors="replace"), flush=True)
            raise
        finally:
            if proc.poll() is None:
                stop(proc)


if __name__ == "__main__":
    exchange(socket.AF_INET, "127.0.0.1")
    exchange(socket.AF_INET6, "::1")
