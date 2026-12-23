"""Native BEP 14 integration. Multicast is restricted to loopback with zero hops."""
import base64
from contextlib import ExitStack
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import time

from BitTorrentTransferTest import EXE, free_port, wait
from BtBackendTest import FLAGS, engine, status, verify
from BtDhtBackendTest import Node, jobs, settings
from BtLpdTest import LocalGroup
from BtMetadataDownloadTest import serve
from BtMetadataTest import child_of, magnet
from BtResumeTest import seeding
from BtSwarmTest import Seed
from TorrentTest import encode


INDEX, NAME = next((i, name) for i, name in socket.if_nameindex()
                   if name in ("lo", "lo0") or "loopback" in name.lower())


def flags(device="127.0.0.1", *nodes):
    return [*settings(*nodes), "--bt-enable-lpd=true", "--bt-lpd-interface=" + device]


class Group(LocalGroup):
    def __init__(self, stack, v6=False):
        super().__init__(stack, INDEX, v6, 6771)

    def offer(self, job):
        self.send(job.seeds[0].port, [job.digest.hex().encode()])

    def receive(self, timeout):
        deadline = time.monotonic() + timeout
        while select.select([self.rx], [], [], max(0, deadline - time.monotonic()))[0]:
            data, addr = self.rx.recvfrom(4096)
            if addr[0] == self.local and addr[1] != self.tx.getsockname()[1]:
                return data
            if time.monotonic() >= deadline:
                break
        return None

    def expect(self, job, port):
        data = self.receive(6)
        prefix = (self.header + f"Port: {port}\r\nInfohash: {job.digest.hex()}\r\n".encode())
        assert data and re.fullmatch(re.escape(prefix) + rb"cookie: [0-9a-f]{16}\r\n\r\n\r\n", data), data

    def quiet(self):
        data = self.receive(.3)
        assert data is None, data


def dual(root):
    with ExitStack() as stack:
        four, six = Group(stack), Group(stack, True)
        for name, device, groups in (("v4", four.local, [four]), ("v6", six.local, [six]),
                                     ("name", NAME, [four, six])):
            folder = root / name
            tcp = free_port()
            with jobs(folder) as create, engine(folder, *flags(device), listen=tcp) as (call, _):
                job = create(groups[-1].local)
                gid = job.add(call, announce=False, pause="true")
                # Paused tasks permit changes here. An active task would fail at the
                # RPC permission check before reaching the discovery policy.
                call("changeOption", gid, {"bt-enable-lpd": "false"}, error=True)
                assert call("getOption", gid)["bt-enable-lpd"] == "true"
                call("unpause", gid)
                for group in (four, six):
                    if group in groups:
                        group.expect(job, tcp)
                    else:
                        group.quiet()
                groups[-1].offer(job)
                groups[-1].offer(job)
                job.finish(call, gid, folder)
                assert job.seeds[0].connections == 1 and not job.events


def toggle(root):
    folder = root / "toggle"
    with jobs(folder) as create, ExitStack() as stack:
        group = Group(stack)
        job = create()
        tcp = free_port()
        with engine(folder, *flags(), listen=tcp) as (call, _):
            gid = job.add(call, pause="true", **{"bt-enable-lpd": "false"})
            for step, value in enumerate(("true", "false", "true")):
                assert call("changeOption", gid, {"bt-enable-lpd": value}) == "OK"
                job.started.clear()
                call("unpause", gid)
                wait(job.started.is_set, 6)
                if not step:
                    group.expect(job, tcp)
                else:
                    group.offer(job)
                    group.quiet()  # Restarting a task cannot reset the interface rate limit.
                if step == 2:
                    job.finish(call, gid, folder)
                    break
                assert not job.seeds[0].connections
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"), 6)


def mixed(root):
    folder = root / "mixed"
    with jobs(folder) as create, Node() as node, ExitStack() as stack:
        group = Group(stack)
        job = create()
        job.gate.clear()
        node.held.add(job.digest)
        tcp = free_port()
        with engine(folder, *flags(group.local, node), listen=tcp) as (call, _):
            gid = job.add(call)
            group.expect(job, tcp)
            wait(lambda: job.started.is_set() and job.digest in node.pending, 6)
            group.offer(job)
            wait(lambda: job.seeds[0].requests, 4)
            job.gate.set()
            node.release(job.digest)
            job.finish(call, gid, folder)
            assert job.seeds[0].connections == 1


def privacy(root):
    folder = root / "privacy"
    with jobs(folder) as create, ExitStack() as stack:
        group = Group(stack)
        private, disabled, parent, public = create(private=True), create(), create(), create()
        tcp = free_port()
        with engine(folder, *flags(), "-j4", listen=tcp) as (call, _):
            # Each excluded task runs before the first public registration, so the
            # send rate limit cannot hide an accidental announcement.
            first = private.add(call)
            off = disabled.add(call, **{"bt-enable-lpd": "false"})
            url = magnet(parent.digest.hex(), parent.url)
            metadata = call("addUri", [url], {"bt-metadata-only": "true"})
            wait(lambda: all(j.started.is_set() for j in (private, disabled, parent)), 6)
            assert status(call, metadata)["btBackend"] == "native"
            group.quiet()
            active = public.add(call, **{"bt-exclude-tracker": "*"})
            group.expect(public, tcp)
            for job in (private, disabled, parent, public):
                group.offer(job)
            public.finish(call, active, folder)
            group.quiet()
            for gid, job in ((first, private), (off, disabled), (metadata, parent)):
                assert status(call, gid) and not job.seeds[0].connections
                call("remove", gid)
                wait(lambda: status(call, gid, "removed"), 6)
            # Explicit binding cannot be honoured by a legacy fallback.
            raw = encode({b"info": private.info})
            call("addTorrent", base64.b64encode(raw).decode(), [], {"pause": "true"}, error=True)


class MetadataPeer(Seed):
    def serve(self, conn):
        serve(conn, encode(self.job.info), "normal", 4, self.job.peer_id)


def children(root):
    for private in (False, True):
        folder = root / ("private-child" if private else "public-child")
        with jobs(folder) as create, ExitStack() as stack:
            group = Group(stack)
            job = create(private=private)
            peer = MetadataPeer(job, group.local, "metadata")
            job.seeds.append(peer)
            announce = job.announce

            def reply(values, server):
                result = announce(values, server)
                # Give only the parent a tracker peer. The child needs LPD.
                if int(values["left"][0]) == 16384:
                    result[b"peers"] = peer.address
                return result

            job.announce = reply
            tcp = free_port()
            with engine(folder, *flags(), "--pause-metadata=true", listen=tcp) as (call, _):
                gid = call("addUri", [magnet(job.digest.hex(), job.url)])
                child = child_of(call, gid, job.digest.hex(), "native")
                assert status(call, gid, "complete")["btBackend"] == "native"
                group.quiet()
                job.started.clear()
                call("unpause", child)
                wait(job.started.is_set, 5)
                if private:
                    group.offer(job)
                    group.quiet()
                    assert status(call, child) and not job.seeds[0].connections
                    call("remove", child)
                    wait(lambda: status(call, child, "removed"), 6)
                else:
                    group.expect(job, tcp)
                    group.offer(job)
                    job.finish(call, child, folder)


def relay(root):
    folder = root / "relay"
    source, middle = folder / "source", folder / "middle"
    with jobs(folder) as create, ExitStack() as stack:
        group = Group(stack, True)
        job = create(group.local)
        source.mkdir()
        (source / job.name).write_bytes(job.data)
        first, second = free_port(), free_port()
        # The downloader must already be listening when the local seed announces.
        with engine(middle, *flags(group.local), "--peer-id-prefix=" + "M" * 20, listen=second) as (b, _):
            y = job.add(b, announce=False, **{"seed-time": "1"})
            group.expect(job, second)
            with engine(source, *flags(group.local), "--check-integrity=true", listen=first) as (a, _):
                x = job.add(a, announce=False, **{"seed-time": "1"})
                group.expect(job, first)
                wait(lambda: seeding(a, x) and seeding(b, y), 8)
                verify(middle / job.name, job.data)
                assert int(a("tellStatus", x)["uploadLength"]) == len(job.data)
                group.offer(job)
                group.quiet()
                assert not job.seeds[0].connections and not job.events
                a("pause", x)
                wait(lambda: status(a, x, "paused"), 6)
            b("remove", y)
            wait(lambda: status(b, y, "removed"), 6)


def resume(root):
    folder = root / "resume"
    with jobs(folder) as create, ExitStack() as stack:
        group = Group(stack)
        job = create()
        tcp = free_port()
        with engine(folder, *flags(), listen=tcp) as (call, _):
            gid = job.add(call, announce=False, **{"max-download-limit": "256K"})
            group.expect(job, tcp)
            group.offer(job)
            wait(lambda: int(status(call, gid)["completedLength"]) >= job.size, 8)
            call("pause", gid)
            paused = wait(lambda: status(call, gid, "paused"), 6)
            done = int(paused["completedLength"])
            assert job.size <= done < len(job.data) and not done % job.size
            group.offer(job)
            group.quiet()
            assert job.seeds[0].connections == 1
        job.seeds[0].requests.clear()
        with engine(folder, *flags(), restore=(gid,), listen=tcp) as (call, _):
            group.quiet()
            assert int(status(call, gid, "paused")["completedLength"]) == done
            call("unpause", gid)
            group.expect(job, tcp)
            group.offer(job)
            job.finish(call, gid, folder)
        assert {i for i, _ in job.seeds[0].requests} == set(range(done // job.size, job.count))


def no_listener(root):
    folder = root / "receive-only"
    with jobs(folder) as create, socket.socket() as busy, ExitStack() as stack:
        busy.bind(("0.0.0.0", 0))
        busy.listen()
        group = Group(stack)
        job = create()
        with engine(folder, *flags(), listen=busy.getsockname()[1]) as (call, _):
            gid = job.add(call)
            wait(job.started.is_set, 5)
            group.quiet()
            group.offer(job)
            job.finish(call, gid, folder)
            group.quiet()


def unavailable(root):
    for device in ("no-such-aria2-interface", "127.0.0.1"):
        folder = root / device
        with jobs(folder) as create:
            job = create()
            path = folder / "local.torrent"
            path.write_bytes(encode({b"info": job.info}))
            args = [EXE, *FLAGS, *flags(device), "--bt-stop-timeout=2", "--resume-db=state.db", "-T", path]
            result = subprocess.run(args, cwd=folder, capture_output=True, timeout=10)
            expected = b"Native LPD" if device.startswith("no-") else b"BitTorrent download stalled"
            assert result.returncode and expected in result.stdout + result.stderr, result
            assert not job.events and not (folder / job.name).exists()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        for test in (dual, toggle, mixed, privacy, children, relay, resume, no_listener, unavailable):
            test(Path(tmp))
            print("PASS", test.__name__, flush=True)
