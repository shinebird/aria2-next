"""Hold concurrent DNS lookups, cancel a subset, and verify the remaining HTTP/2 files."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

import Http2CancellationTest as h2


class PendingDns:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.03)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.release = threading.Event()
        self.condition = threading.Condition()
        self.names = set()
        self.requests = collections.Counter()
        self.by_client = collections.defaultdict(set)
        self.thread = threading.Thread(target=self.serve)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join()
        self.sock.close()

    def serve(self):
        held = []
        while not self.stop.is_set():
            if self.release.is_set():
                while held:
                    self.sock.sendto(*held.pop())
            try:
                packet, addr = self.sock.recvfrom(4096)
            except (socket.timeout, ConnectionResetError):
                continue
            # A cancelled client's UDP port can be reassigned before a late
            # answer arrives. Never treat a DNS response as another question.
            if len(packet) < 12 or packet[2] & 0x80:
                continue
            pos = 12
            while packet[pos]:
                pos += packet[pos] + 1
            name = packet[13:13 + packet[12]].lower()
            with self.condition:
                self.requests[name] += 1
            response = (packet[:2] + bytes.fromhex("81800001000100000000") +
                        packet[12:pos + 5] + bytes.fromhex("c00c000100010000000100047f000001"))
            if name.startswith(b"hold") and not self.release.is_set():
                held.append((response, addr))
                with self.condition:
                    self.names.add(name)
                    self.by_client[addr].add(name)
                    self.condition.notify_all()
            else:
                self.sock.sendto(response, addr)


def exercise(ws, tmp, secret, port, dns, op, count, index):
    replies = {}
    events = collections.defaultdict(set)

    def send(key, method, *params):
        ws.send(json.dumps(dict(jsonrpc="2.0", id=key, method="aria2." + method,
                                params=["token:" + secret, *params])))

    def until(done):
        while not done():
            msg = json.loads(ws.recv())
            h2.check("error" not in msg and msg.get("method") != "aria2.onDownloadError", msg)
            if "id" in msg:
                replies[msg["id"]] = msg["result"]
            else:
                events[msg["method"][6:]].add(msg["params"][0]["gid"])

    # Alternate a cold burst with a burst after successful network replies.
    # Different origins keep HTTP connection reuse out of the DNS assertion.
    if index % 2:
        for i in range(2):
            name = f"prime{i}"
            send(name, "addUri", [f"https://{name}.test:{port}/{name}.bin"])
            until(lambda: name in replies and replies[name] in events["onDownloadComplete"])
            data = (tmp / f"{name}.bin").read_bytes()
            h2.check(hashlib.sha256(data).digest() == hashlib.sha256(b"k" * 65536).digest(), name)
        replies.clear()
        events.clear()

    for i in range(count):
        send(i, "addUri", [f"https://hold{i}.test:{port}/{i}.bin"])
    until(lambda: len(replies) == count)
    with dns.condition:
        h2.check(dns.condition.wait_for(lambda: len(dns.names) == count, timeout=3),
                 ("DNS fan-out", dns.names))
        # Pausing and resuming may create a fresh query later.
        h2.check(all(n == 1 for n in dns.requests.values()), ("duplicate lookup", dns.requests))
        # No packet has been released yet. A fourth A lookup sharing a
        # socket could inherit three fast replies before its native submission.
        h2.check(all(len(names) <= 3 for names in dns.by_client.values()),
                 ("too many outstanding A lookups", dns.by_client))
    if op in ("shutdown", "forceShutdown"):
        send("x", op)
        return 0
    all_gids = set(replies.values())
    targets = {replies[i] for i in range(count) if (i + index) % 2 == 0}
    paused = "pause" in op.lower()
    if op == "pauseAll":
        targets = all_gids
        send("all", op)
    else:
        for gid in targets:
            send(gid, op, gid)
    until(lambda: targets <= events["onDownloadPause" if paused else "onDownloadStop"])
    if index % 2:
        dns.release.set()
    if paused:
        if op == "pauseAll":
            send("resume", "unpauseAll")
        else:
            for gid in targets:
                send("resume" + gid, "unpause", gid)
    dns.release.set()
    expected = all_gids if paused else all_gids - targets
    until(lambda: expected <= events["onDownloadComplete"])
    h2.check(events["onDownloadComplete"] == expected, events)
    for i in range(count):
        if replies[i] in expected:
            data = (tmp / f"{i}.bin").read_bytes()
            h2.check(hashlib.sha256(data).digest() == hashlib.sha256(b"k" * 65536).digest(), i)
    send("end", "shutdown")
    return len(expected)


def trial(binary, root, index):
    op = ("pause", "forcePause", "remove", "forceRemove", "pauseAll",
          "shutdown", "forceShutdown")[index % 7]
    count = (2, 8, 16)[(index // 7) % 3]
    with tempfile.TemporaryDirectory(dir=root) as folder:
        tmp = Path(folder)
        secret = secrets.token_hex(16)
        cfg = dict(size=65536, cap=100, victim=-1, phase="dns")
        dns = PendingDns()
        peer = client = ws = None
        try:
            peer = subprocess.Popen(["node", "-e", h2.PEER, json.dumps(cfg)], cwd=tmp,
                                    stdout=subprocess.PIPE, text=True)
            http_port = int(peer.stdout.readline())
            with h2.rpc_port() as port:
                args = [binary, "--no-conf", "--no-netrc", "--no-proxy=.test,127.0.0.1",
                        "--quiet", "--enable-rpc", "--check-certificate=false",
                        f"--rpc-secret={secret}", f"--rpc-listen-port={port}",
                        "--async-dns=true", f"--async-dns-server=127.0.0.1:{dns.port}",
                        "--io-threads=1", "--disable-ipv6=true", "-s1", "-x1", f"-j{count}",
                        "--enable-http2=true", "--enable-http3=false", "--use-head=false",
                        "--dir=.", "--resume-db=resume.db", "--file-allocation=none",
                        "--max-tries=1", "--connect-timeout=8", "--timeout=8"]
                env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
                client = subprocess.Popen(args, cwd=tmp, stdout=subprocess.DEVNULL, env=env)
                ws = h2.connect(client, port)
            files = exercise(ws, tmp, secret, http_port, dns, op, count, index)
            code = client.wait(timeout=12)
            h2.check(code in ((0, 7) if not files else (0,)), (op, code))
            return dict(index=index, op=op, count=count, verified=files, exit=code)
        finally:
            if ws:
                ws.close(timeout=0.01)
            for proc in (client, peer):
                if proc and proc.poll() is None:
                    proc.kill()
                    proc.wait()
            dns.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args()
    openssl = shutil.which("openssl") or Path(sys.prefix) / "Library/bin/openssl.exe"
    if not (hasattr(h2.websocket, "create_connection") and shutil.which("node")
            and Path(openssl).is_file()):
        return 77
    os.environ["NO_PROXY"] = "127.0.0.1"
    with tempfile.TemporaryDirectory() as root:
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem"],
                       env={**os.environ, "OPENSSL_CONF": os.devnull}, cwd=root,
                       check=True, stderr=subprocess.PIPE)
        with h2.ThreadPoolExecutor(args.jobs) as workers:
            def run(i):
                return trial(args.binary.resolve(), root, i)

            for case in workers.map(run, range(7 * args.rounds)):
                print(json.dumps(case), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
