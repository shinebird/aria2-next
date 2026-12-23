"""Bounded DHT lookups using only loopback UDP nodes and an optional aria2c peer."""
from contextlib import ExitStack
import re
import select
import socket
import struct
import subprocess
import sys
import time

from BitTorrentTransferTest import EXE, stop
from BtDhtRpcTest import exchange
from TorrentTest import encode


def node_id(first):
    return bytes([first]) + bytes(19)


def run(mode):
    dual = mode == "multi"
    families = [4, 6] if dual else [4]
    ranks = [230] + (list(range(90, 0, -10)) if dual else list(range(64, 0, -1)))
    ips = {4: socket.inet_aton("127.0.0.1"), 6: socket.inet_pton(socket.AF_INET6, "::1")}
    clients, servers, queries, announced = {}, {}, {}, {}
    waiting, release_at = {}, {}
    target = bytes(19) + b"\x01"

    def contact(family, rank):
        port = servers[family, rank].getsockname()[1]
        return node_id(rank) + ips[family] + struct.pack("!H", port)

    def response(family, rank, method, raw):
        key = b"nodes" if family == 4 else b"nodes6"
        result = {b"id": node_id(rank)}
        token = bytes([0, family, rank, 255])
        if method == b"ping":
            assert dual and (family, rank) == (4, 230)
        elif method == b"find_node":
            assert dual and rank == 230
            assert b"6:target20:" + node_id(250 if family == 4 else 251) in raw
            assert b"4:wantl2:n42:n6e" in raw
            # A single IPv4 seed must suffice to bootstrap both routing tables.
            result[b"nodes"] = contact(4, 230)
            result[b"nodes6"] = contact(6, 230)
        elif method == b"get_peers":
            assert b"9:info_hash20:" + target in raw and b"4:want" not in raw
            assert rank not in queries[family], (family, rank)
            queries[family].append(rank)
            if not dual and rank != 230:
                return None
            result[b"token"] = token
            result[key] = b""
            if rank == 230:
                related = ranks[1:9] if dual else ranks[1:]
                result[key] = b"".join(contact(family, r) for r in related)
                if dual:
                    result[b"values"] = [ips[f] + struct.pack("!H", 5000 + i)
                                         for i in range(32) for f in families]
            elif rank == 30:
                # A closer contact plus a cycle, a duplicate and a conflicting ID.
                result[key] = (contact(family, 10) * 2 + contact(family, 230)
                               + node_id(5) + contact(family, 10)[20:])
        else:
            assert method == b"announce_peer" and dual
            assert b"9:info_hash20:" + target in raw and b"4:porti6881e" in raw
            assert b"5:token4:" + token in raw
            assert rank not in announced[family]
            announced[family].append(rank)
            if rank == 40:
                return None
        return result

    with ExitStack() as stack:
        for family in families:
            queries[family], announced[family], waiting[family] = [], [], []
            for rank in ranks:
                af = socket.AF_INET if family == 4 else socket.AF_INET6
                sock = stack.enter_context(socket.socket(af, socket.SOCK_DGRAM))
                sock.bind(("127.0.0.1" if family == 4 else "::1", 0))
                servers[family, rank] = sock
        sockets = {s: key for key, s in servers.items()}
        args = [EXE, "--run_test=lookupPeer", "--", mode, str(servers[4, 230].getsockname()[1])]
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        stack.callback(stop, proc)
        until = time.monotonic() + 18
        while proc.poll() is None:
            assert time.monotonic() < until, (queries, announced)
            for sock in select.select(list(sockets), [], [], 0.02)[0]:
                raw, remote = sock.recvfrom(2048)
                family, rank = sockets[sock]
                assert clients.setdefault(family, remote) == remote
                tx = re.search(rb"2:roi1e1:t4:(.{4})1:y1:qe$", raw, re.S)[1]
                method = re.search(rb"1:q\d+:([a-z_]+)", raw)[1]
                reply = response(family, rank, method, raw)
                out = encode({b"t": tx, b"y": b"r", b"r": reply} if reply is not None else
                             {b"t": tx, b"y": b"e", b"e": [203, b"rejected"]})
                if dual and rank != 230 and method == b"get_peers":
                    if waiting[family] is not None:
                        waiting[family].append((sock, out, remote))
                        assert len(waiting[family]) <= 3
                        if len(waiting[family]) == 3:
                            release_at[family] = time.monotonic() + 0.05
                        continue
                sock.sendto(out, remote)
            for family in families:
                if family in release_at and time.monotonic() >= release_at[family]:
                    assert set(queries[family][1:4]) == {20, 30, 40}
                    for sock, data, remote in reversed(waiting[family]):
                        if sockets[sock][1] != 20:
                            sock.sendto(data, remote)
                    waiting[family] = None
                    del release_at[family]
        output = proc.stdout.read()
        assert proc.returncode == 0, (output, queries, announced)
        for family in families:
            if dual:
                assert set(queries[family]) == set(ranks), queries
                assert sorted(announced[family]) == [10, 30, 40, 50, 60, 70, 80, 90], announced
            else:
                assert queries[family][0] == 230
                assert sorted(queries[family][1:]) == list(range(1, 32)), queries
                assert not announced[family]
            print(mode, family, "queried", queries[family], "announced", announced[family], flush=True)


if __name__ == "__main__":
    if sys.argv[2] == "local":
        run("multi")
        run("limit")
    else:
        exchange(socket.AF_INET, "127.0.0.1")
        exchange(socket.AF_INET6, "::1")
