"""BEP 14 on loopback only, using two independent UDP families and an ephemeral group port."""
from contextlib import ExitStack
import re
import select
import socket
import struct
import subprocess
import sys
import time

A, B = b"a" * 40, b"b" * 40
GROUP4, GROUP6 = "239.192.152.143", "ff15::efc0:988f"


class LocalGroup:
    def __init__(self, stack, index, v6=False, port=0):
        family = socket.AF_INET6 if v6 else socket.AF_INET
        self.local = "::1" if v6 else "127.0.0.1"
        group = GROUP6 if v6 else GROUP4
        self.rx = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        self.tx = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        if v6:
            self.rx.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.rx.bind(("::" if v6 else "0.0.0.0", port))
        self.port = self.rx.getsockname()[1]
        self.target = (group, self.port)
        self.tx.bind((self.local, 0))
        if v6:
            join = socket.inet_pton(family, group) + struct.pack("=I", index)
            self.rx.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, join)
            self.tx.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            self.tx.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 0)
        else:
            addr = socket.inet_aton(self.local)
            self.rx.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + addr)
            self.tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, addr)
            self.tx.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 0)
        host = f"[{group}]" if v6 else group
        self.header = f"BT-SEARCH * HTTP/1.1\r\nHost: {host}:{self.port}\r\n".encode()

    def send(self, port, hashes, extra=b""):
        raw = self.header + f"Port: {port}\r\n".encode()
        raw += b"".join(b"Infohash: " + h + b"\r\n" for h in hashes)
        self.tx.sendto(raw + extra + b"\r\n\r\n", self.target)

    def announcement(self):
        deadline = time.monotonic() + 5
        while True:
            self.rx.settimeout(max(.01, deadline - time.monotonic()))
            data, addr = self.rx.recvfrom(4096)
            assert addr[0] == self.local and time.monotonic() < deadline
            if addr[1] == self.tx.getsockname()[1]:
                continue
            # No stale registration and no unexpected extra hash or payload.
            expected = self.header + b"Port: 4242\r\nInfohash: " + A + b"\r\ncookie: "
            match = re.fullmatch(re.escape(expected) + rb"([0-9a-f]{16})\r\n\r\n\r\n", data)
            assert match, (data, addr)
            return match[1]


def exchange(v4, v6, index):
    args = [sys.argv[1], "--run_test=loopback", "--", str(v4.port), str(index)]
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            for line in proc.stdout:
                if b"LPD READY" in line:
                    break
            else:
                raise AssertionError("LPD service did not start")
            assert not select.select([v4.rx, v6.rx], [], [], .15)[0], "Announced with no TCP listener"
            # An oversized datagram must not disable subsequent receives on Windows.
            v4.send(48806, [A], b"X: " + b"x" * 2048 + b"\r\n")
            v4.send(48801, [A])
            v4.send(48801, [A, B.upper(), A], b"X-Extension: yes\r\n")
            cookie = v4.announcement()
            assert cookie == v6.announcement()
            # All of these must be ignored before the two final valid messages.
            v4.send(48801, [A])
            v4.send(48803, [B, b"c" * 40])
            v4.send(48804, [A], b"cookie: " + cookie + b"\r\n")
            v4.send(4242, [A])
            v4.send(48805, [A], b"Port: 1\r\n")
            v4.send(48802, [A], b"X-Forwarded-For: 192.0.2.42\r\n")
            v6.send(48801, [A])
            output = proc.communicate(timeout=10)[0]
            assert proc.returncode == 0 and b"LPD DRAINED" in output, output
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    loopback = next(i for i, name in socket.if_nameindex()
                    if name in ("lo", "lo0") or "loopback" in name.lower())
    with ExitStack() as stack:
        four = LocalGroup(stack, loopback)
        six = LocalGroup(stack, loopback, True, four.port)
        exchange(four, six, loopback)
    print("PASS loopback multicast, IPv4 and IPv6, routing, filtering and drain")
