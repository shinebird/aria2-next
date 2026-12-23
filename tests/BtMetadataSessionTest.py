"""Online v1 magnet parents over real RPC and loopback HTTP(S), UDP and TCP."""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import shutil
import tempfile
import time

from BitTorrentTransferTest import encode, wait
from BtBackendTest import NATIVE, engine, row, source, status
from BtContinueTest import LOCAL, add, serving, tracker
from BtHttpsTrackerTest import certificate, check_requests, secure
from BtMetadataDownloadTest import BLOCK, PAYLOAD, data, expect, extension, info_bytes, message, serve
from BtMetadataTest import child_of, magnet
from BtSingleFileTest import read
from BtSwarmTest import Seed
from BtUdpTrackerTest import tracker as datagrams

ONLY = {"bt-metadata-only": "true", "bt-save-metadata": "true"}
EVENTS = [("started", 0, BLOCK), ("stopped", 0, BLOCK)]


class MetadataPeer(Seed):
    def serve(self, conn):
        job = self.job
        if self.role not in ("hold", "pacing"):
            serve(conn, job.info, self.role, 1 if self.role == "limited" else 4, job.peer_id)
            return
        # Deliver one valid block, then hold the rest until the engine cancels.
        hello = read(conn, 68)
        assert hello[25] & 16 and hello[28:] == job.digest + job.peer_id
        conn.sendall(hello[:48] + b"R" * 20)
        expect(conn, extension(0, {b"m": {b"ut_metadata": 1}}))
        conn.sendall(extension(0, {b"m": {b"ut_metadata": 43}, b"metadata_size": len(job.info)}))
        for i in range(1 if self.role == "pacing" else 3):
            expect(conn, message(0, i, 43))
        conn.sendall(data(job.info, 0))
        job.started.set()
        assert not conn.recv(1)


@contextmanager
def fixture(folder, role, *, host="127.0.0.1", private=False):
    with source(folder, "empty") as job:
        job.info = info_bytes(2 * BLOCK + 3)
        if private:
            job.info = job.info[:-1] + b"7:privatei1ee"
        job.digest = hashlib.sha1(job.info).digest()
        job.cache = folder / (job.digest.hex() + ".torrent")
        job.seeds.append(MetadataPeer(job, host, role))
        yield job
        assert not (folder / "sample").exists()


def finished(call, gid, job):
    state = wait(lambda: status(call, gid, "complete"), 15)
    assert state["btBackend"] == "native" and state["infoHash"] == job.digest.hex(), state
    assert not state.get("followedBy") and not state["files"] and state["uploadLength"] == "0"
    raw = job.cache.read_bytes()
    if state["bittorrent"]["announceList"]:
        assert raw.endswith(b"4:info" + job.info + b"e")
    else:
        assert raw == b"d4:info" + job.info + b"e"
    assert int(state["totalLength"]) == int(state["completedLength"]) == len(raw)
    return state


def mixed(root):
    folder = root / "mixed"
    if not shutil.which("openssl"):
        print("No openssl for local HTTPS fixture", flush=True)
        return
    pair = certificate(root, "tracker", "DNS:localhost")
    with fixture(folder, "normal") as job, secure(job, pair, "localhost") as tls, \
            datagrams(job) as udp, datagrams(job) as unused:
        bad = MetadataPeer(job, "127.0.0.1", "corrupt")
        # Keep the bad peer out of the UDP server's list.
        original = job.announce
        identities = []

        def announce(values, server):
            original(values, server)
            identities.append((job.peer_id, int(values["port"][0])))
            assert values["uploaded"] == ["0"]
            return {b"interval": 60, b"peers": bad.address if server is tls else b""}

        job.announce = announce
        try:
            urls = [job.url, tls.url, udp.url, unused.url]
            excluded = job.url + "&excluded=1"
            uri = magnet(job.digest.hex(), *urls[:2], excluded, urls[2])
            with engine(folder, *NATIVE, f"--ca-certificate={pair[0]}", "--tls-split-client-hello=64",
                        "--tls-split-mode=record") as (call, _):
                gid = call("addUri", [uri], {**ONLY, "bt-exclude-tracker": excluded,
                                             "bt-tracker": urls[0] + "," + urls[-1]})
                result = finished(call, gid, job)
                tiers = [[url] for url in urls]
                assert result["bittorrent"]["announceList"] == tiers, result
                assert encode([[url.encode()] for url in urls]) in job.cache.read_bytes()
                assert job.events == [EVENTS[0]] * 3 + [EVENTS[1]] * 3, job.events
                assert udp.events == EVENTS and not any(udp.uploads) and not unused.connects
                assert identities == [(udp.identity[0], udp.identity[2])] * 4
                assert bad.connections == job.seeds[0].connections == 1
                check_requests(tls, "localhost")
                # Loading the saved torrent creates one content GID, preserving tiers.
                cached = call("addUri", [magnet(job.digest.hex(), *urls)],
                              {"pause": "true", "bt-load-saved-metadata": "true"})
                state = wait(lambda: status(call, cached, "paused"))
                assert state["btBackend"] == "native" and state["bittorrent"]["announceList"] == tiers
                assert len(state["files"]) == 1 and not state.get("following")
                call("remove", cached)
        finally:
            job.seeds.append(bad)
    print("PASS HTTP empty -> HTTPS bad info -> UDP verified, saved tiers", flush=True)


def restart(root):
    folder = root / "restart"
    with fixture(folder, "hold") as job, datagrams(job) as unused:
        uri = magnet(job.digest.hex(), job.url, unused.url)
        with engine(folder, *NATIVE) as (call, _):
            gid = call("addUri", [uri], {**ONLY, "enable-peer-exchange": "true"})
            assert job.started.wait(8)
            assert call("getOption", gid)["enable-peer-exchange"] == "true"
            assert status(call, gid)["btBackend"] == "native"
            call("pause", gid)
            paused = wait(lambda: status(call, gid, "paused"), 5)
            assert paused["completedLength"] == "0" and not paused.get("followedBy")
            assert job.events == EVENTS and not job.cache.exists()
            assert row(folder, "SELECT count(*) FROM task_proto_ext WHERE task_id IN "
                       "(SELECT task_id FROM tasks WHERE gid=?)", gid) == (0,)
        job.seeds[0].role = "normal"
        with engine(folder, *NATIVE, restore=(gid,)) as (call, _):
            assert status(call, gid, "paused")["btBackend"] == "native"
            assert job.seeds[0].connections == 1
            call("unpause", gid)
            finished(call, gid, job)
            assert job.seeds[0].connections == 2 and job.events == EVENTS * 2
        assert not unused.connects
    print("PASS partial info discarded, same GID restored", flush=True)


def cancel(root, stage):
    folder = root / stage
    with fixture(folder, "hold") as job, datagrams(job, "silent") as silent:
        extra = ["--max-download-limit=1"] if stage == "rate" else []
        if stage == "rate":
            job.seeds[0].role = "pacing"
        urls = [job.url, silent.url]
        if stage == "tracker":
            urls.reverse()
        with engine(folder, *NATIVE, *extra) as (call, _):
            gid = call("addUri", [magnet(job.digest.hex(), *urls)], ONLY)
            if stage == "tracker":
                wait(lambda: silent.connects, 8)
            else:
                assert job.started.wait(8)
            call("remove", gid)
            state = wait(lambda: status(call, gid, "removed"), 4)
            assert not state.get("followedBy") and not job.cache.exists()
            if stage == "tracker":
                assert not job.events and not job.seeds[0].connections
            else:
                assert not silent.connects and job.events == EVENTS, job.events
    print("PASS remove during", stage, flush=True)


def exhausted(root, stall):
    folder = root / ("timeout" if stall else "exhausted")
    role = "hold" if stall else "corrupt"
    with fixture(folder, role) as job:
        with engine(folder, *NATIVE, "--bt-stop-timeout=2" if stall else "--bt-stop-timeout=0") as (call, proc):
            gid = call("addUri", [magnet(job.digest.hex(), job.url)], ONLY)
            wait(lambda: call("tellStatus", gid, ["status"])["status"] == "error", 12)
            state = call("tellStatus", gid)
            code = 2 if stall else 1
            assert state["btBackend"] == "native" and state["errorCode"] == str(code), state
            assert not state.get("followedBy") and not job.cache.exists()
            assert job.events == [EVENTS[0]] + [("update", 0, BLOCK)] * (0 if stall else 2) + [EVENTS[1]]
            assert job.seeds[0].connections == (1 if stall else 3)
            if not stall:
                assert "info-hash mismatch" in state["errorMessage"], state
            assert call("shutdown") == "OK" and proc.wait(15) == code
    print("PASS", folder.name, flush=True)


def limited(root, key):
    folder = root / key
    with fixture(folder, "limited") as job, engine(folder, *NATIVE, f"--{key}=16384") as (call, _):
        before = time.monotonic()
        gid = call("addUri", [magnet(job.digest.hex(), job.url)], ONLY)
        finished(call, gid, job)
        assert time.monotonic() - before >= .95
        assert job.events == EVENTS and job.seeds[0].connections == 1
    print("PASS", key, flush=True)


def native_pair(root):
    folder = root / "pair"
    folder.mkdir()
    src = folder / "seed"
    src.mkdir()
    (src / "sample").write_bytes(PAYLOAD)
    info = info_bytes(2 * BLOCK + 3)
    digest = hashlib.sha1(info).hexdigest()
    with tracker() as (server, url):
        raw = b"d8:announce" + encode(url.encode()) + b"4:info" + info + b"e"
        with engine(src, *LOCAL, listen=server.seed_port) as (sender, _):
            seed = add(sender, raw)
            serving(sender, seed, len(PAYLOAD))
            with engine(folder, *NATIVE, "--pause-metadata=true", "--enable-peer-exchange=true") as (call, _):
                # aria2c exposes both configured tiers. Each session should register
                # only once and merging the parent URI must not create a third tier.
                parent = call("addUri", [magnet(digest, url, url)])
                child = child_of(call, parent, digest, "native")
                state = call("tellStatus", parent)
                assert state["btBackend"] == "native" and not (folder / "sample").exists()
                for gid in (parent, child):
                    assert call("tellStatus", gid, ["bittorrent"])["bittorrent"]["announceList"] == [[url], [url]]
                assert [r[3:] for r in server.history if r[0] != server.seed_port] == [
                    ("started", 0, BLOCK, 0), ("stopped", 0, BLOCK, 0)]
                call("unpause", child)
                assert wait(lambda: status(call, child, "complete"))["btBackend"] == "native"
                assert (folder / "sample").read_bytes() == PAYLOAD
                assert not (folder / (digest + ".torrent")).exists()
    print("PASS native seed -> native magnet -> native payload", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        native_pair(root)
        mixed(root)
        restart(root)
        for stage in ("tracker", "peer", "rate"):
            cancel(root, stage)
        for stall in (False, True):
            exhausted(root, stall)
        for key in ("max-download-limit", "max-overall-download-limit"):
            limited(root, key)
