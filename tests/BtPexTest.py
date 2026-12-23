"""Native v1 peer exchange using loopback trackers and independent peers."""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading

from BitTorrentTransferTest import ARIA, BODY, client, free_port, torrent, wait
from BtBackendTest import MeteredSeed, NATIVE, engine, source, status, verify
from BtContinueTest import LOCAL, add, block, closed, hello, serving, tracker
from BtExchangeTest import message
from BtMetadataDownloadTest import extension, message as metadata_request
from BtMetadataSessionTest import MetadataPeer
from BtMetadataTest import child_of, magnet
from BtSingleFileTest import frame, read
from BtSwarmTest import Seed

PEX = "--enable-peer-exchange=true"
LOCAL_ID = 2
REMOTE_ID = 37


def mapping(number, port=None):
    header = {b"m": {b"ut_metadata": 9, b"ut_pex": number}}
    if port is not None:
        header[b"p"] = port
    return extension(0, header)


def compact(port):
    return socket.inet_aton("127.0.0.1") + struct.pack("!H", port)


def check_mapping(conn, enabled, port=None):
    msg = message(conn)
    assert msg[:2] == b"\x14\0" and b"11:ut_metadatai1e" in msg, msg
    if enabled:
        assert b"6:ut_pexi2e" in msg, msg
    else:
        assert b"ut_pex" not in msg, msg
    if port:
        assert b"1:pi" + str(port).encode() + b"e" in msg, msg


class Referral(Seed):
    """The only tracker result. No pieces, just a pointer to a complete peer."""
    def __init__(self, job, target, enabled):
        self.target = target
        self.enabled = enabled
        self.replied = threading.Event()
        self.confirmed = threading.Event()
        super().__init__(job, "127.0.0.1", "none")

    def serve(self, conn):
        h = read(conn, 68)
        assert h[25] & 16 and h[28:48] == self.job.digest and h[48:] == self.job.peer_id
        conn.sendall(h[:48] + b"R" * 20)
        check_mapping(conn, self.enabled)
        assert message(conn) == b"\x02"
        key = b"added6" if self.target.family == socket.AF_INET6 else b"added"
        contact = {key: self.target.address, key + b".f": b"\x02"}
        conn.sendall(mapping(41, self.port) + extension(0, {b"m": {b"ut_pex": REMOTE_ID}}) +
                     frame(5, bytes((self.job.count + 7) // 8)) + frame(1) +
                     extension(LOCAL_ID, {}) + extension(LOCAL_ID, contact) +
                     frame(2) + metadata_request(0, 0))
        # An independent metadata request after the referral must still be served,
        # including on private torrents. Only data blocks count as payload.
        info = self.job.info
        reply = extension(9, {b"msg_type": 1, b"piece": 0, b"total_size": len(info)}, info)
        while True:
            msg = message(conn)
            if msg == b"\x01":
                continue
            if msg == reply[4:]:
                self.replied.set()
            elif msg[0] == 20:
                assert self.enabled and not self.confirmed.is_set(), msg
                expected = {key: self.target.address, key + b".f": b"\x10"}
                assert msg == extension(REMOTE_ID, expected)[4:], msg
                self.confirmed.set()
            else:
                assert msg[0] == 4, msg


def discovery(root, host, enabled=True, private=False, via_magnet=False):
    label = "private" if private else "off" if not enabled else "v6" if ":" in host else "v4"
    folder = root / ("magnet-" + label if via_magnet else label)
    allowed = enabled and not private
    extra = [PEX, "--pause-metadata=true"] if via_magnet else []
    with source(folder, "empty") as job, engine(folder, *NATIVE, *extra) as (call, _):
        path = job.prefix.with_suffix(".torrent")
        raw = path.read_bytes()
        job.info = raw.partition(b"4:info")[2][:-1]
        if private:
            changed = job.info[:-1] + b"7:privatei1ee"
            path.write_bytes(raw.replace(job.info, changed))
            job.info = changed
            job.digest = hashlib.sha1(changed).digest()
        full = MeteredSeed(job, host, "plain")
        first = Referral(job, full, allowed)
        job.seeds.extend([first, full])
        original = job.announce
        contact = first

        def announce(values, server):
            original(values, server)
            return {b"peers": contact.address, b"interval": 120}

        job.announce = announce
        start = 0
        if via_magnet:
            # The metadata fixture requires an exact metadata-only handshake.
            contact = MetadataPeer(job, "127.0.0.1", "normal")
            job.seeds.append(contact)
            digest = job.digest.hex()
            parent = call("addUri", [magnet(digest, job.url)])
            gid = child_of(call, parent, digest, "native")
            assert status(call, parent, "complete")["btBackend"] == "native"
            assert call("getOption", gid)["enable-peer-exchange"] == "true"
            assert contact.connections == 1 and not first.connections and not full.connections
            contact = first
            start = len(job.events)
            call("unpause", gid)
        else:
            gid = job.add(call, **{"enable-peer-exchange": str(enabled).lower()})
        assert wait(lambda: status(call, gid))["btBackend"] == "native"
        assert first.replied.wait(8), (job.events, job.errors)
        if allowed:
            assert first.confirmed.wait(8), (job.events, job.errors, full.requests)
            full.commands.put("finish")
            wait(lambda: status(call, gid, "complete"))
            verify(folder / "source.bin", job.data)
            assert full.connections == 1 and full.requests and not first.requests
            job.check_transfer(len(job.data), start=start)
        else:
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"))
            assert not full.connections and not first.confirmed.is_set()
            call("remove", gid)
        print("PASS tracker has no pieces", folder.name, "target connections", full.connections, flush=True)


@contextmanager
def incoming(port, digest, identity, enabled):
    with socket.create_connection(("127.0.0.1", port), timeout=8) as sock:
        h = bytearray(hello(digest))
        h[25] |= 16
        h[48:] = identity * 20
        sock.sendall(h)
        reply = read(sock, 68)
        assert reply[25] & 16 and reply[28:48] == h[28:48]
        check_mapping(sock, enabled, port if enabled else None)
        assert message(sock)[0] == 5
        yield sock


def seed(root):
    folder = root / "seed"
    folder.mkdir()
    (folder / "sample").write_bytes(BODY)
    with tracker() as (server, url), socket.socket() as trap:
        port = server.seed_port
        raw, digest = torrent("sample", BODY, url)
        trap.bind(("127.0.0.1", 0))
        trap.listen()
        advertised = trap.getsockname()[1]
        with engine(folder, *LOCAL, PEX, listen=port) as (call, _):
            gid = add(call, raw)
            serving(call, gid, len(BODY))
            with incoming(port, digest, b"A", True) as a, incoming(port, digest, b"B", True) as b:
                # No listening port yet. A's referral is neither dialled nor forwarded.
                a.sendall(mapping(18) + extension(0, {b"m": {b"ut_pex": 0}}) +
                          extension(0, {b"m": {b"ut_pex": REMOTE_ID}}) +
                          extension(LOCAL_ID, {b"added": compact(advertised)}) + frame(2))
                assert message(a) == b"\x01"
                b.sendall(mapping(21) + frame(2))
                assert message(b) == b"\x01"
                block(a, BODY)
                assert not select.select([a, b, trap], [], [], .1)[0]
                # Use the IP of the connection and its advertised port, never the source port.
                b.sendall(extension(0, {b"p": advertised, b"ipv4": b"\x7f\0\0\x02"}))
                expected = {b"added": compact(advertised), b"added.f": b"\0"}
                assert message(a) == extension(REMOTE_ID, expected)[4:]
                b.sendall(extension(LOCAL_ID, {b"added": compact(1234), b"added.f": b""}))
                closed(b)
                block(a, BODY, 1)
                assert not select.select([a, trap], [], [], .1)[0]
                call("changeOption", gid, {"enable-peer-exchange": "false"}, error=True)
                assert call("getOption", gid)["enable-peer-exchange"] == "true"
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"))
                closed(a)
            assert call("changeOption", gid, {"enable-peer-exchange": "false"}) == "OK"
            call("unpause", gid)
            serving(call, gid, len(BODY))
            with incoming(port, digest, b"C", False) as c:
                c.sendall(mapping(22, advertised) + extension(LOCAL_ID, {b"added": b"x"}) + frame(2))
                assert message(c) == b"\x01"
                block(c, BODY)
                call("remove", gid)
                closed(c)
            assert not select.select([trap], [], [], .1)[0]
    print("PASS seed listen ports, remap, isolation, pause, disable, remove", flush=True)


def reference(root):
    folder, out = root / "sender", root / "receiver"
    folder.mkdir()
    out.mkdir()
    (folder / "sample").write_bytes(BODY)
    with tracker() as (server, url), engine(folder, *LOCAL, PEX, listen=server.seed_port) as (call, _):
        raw, digest = torrent("sample", BODY, url)
        path = folder / "source.torrent"
        path.write_bytes(raw)
        gid = add(call, raw)
        serving(call, gid, len(BODY))
        with incoming(server.seed_port, digest, b"D", True) as observer:
            observer.sendall(mapping(REMOTE_ID) + frame(2))
            assert message(observer) == b"\x01"
            remote = free_port()
            proc = subprocess.run(client(ARIA, PEX, f"--listen-port={remote}", "--quiet=true",
                                         "--stop=20", "-T", path), cwd=out, timeout=30)
            assert proc.returncode == 0, proc.returncode
            verify(out / "sample", BODY)
            expected = {b"added": compact(remote), b"added.f": b"\0"}
            assert message(observer) == extension(REMOTE_ID, expected)[4:]
    print("PASS aria2c download and advertised listening port", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        discovery(root, "127.0.0.1")
        discovery(root, "::1")
        discovery(root, "127.0.0.1", enabled=False)
        discovery(root, "127.0.0.1", private=True)
        discovery(root, "::1", via_magnet=True)
        discovery(root, "::1", private=True, via_magnet=True)
        seed(root)
        if sys.argv[2] != "local":
            reference(root)
