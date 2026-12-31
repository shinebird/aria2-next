"""Exercise cancellation against an isolated TLS/HTTP2 peer, using the real RPC process.

Default is a small CTest run. For stress use --original 500 --extended 1000 --jobs 6.
Each line on stdout is a JSON record for one independent client process.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

try:
    import websocket
except ImportError:
    websocket = None


# A delayed response makes the original race reproducible. For targeted cases
# signal the actual request phase before issuing the RPC, without a fixed guess.
PEER = r"""
const fs = require('node:fs'), h2 = require('node:http2');
const config = JSON.parse(process.argv[1]);
const server = h2.createSecureServer({
    key: fs.readFileSync('../key.pem'), cert: fs.readFileSync('../cert.pem'),
    settings: {maxConcurrentStreams: config.cap}
});
const data = Buffer.alloc(config.size, 'k');
const mark = name => fs.writeFileSync(name, '');
function trace(event, port, detail) {
    if (config.trace) fs.appendFileSync('http2-events.jsonl',
        JSON.stringify({time: Number(process.hrtime.bigint()) / 1e9, event, port, detail}) + '\n');
}
server.on('session', session => {
    const port = session.socket.remotePort;
    trace('session', port);
    session.on('error', err => trace('session-error', port, err.message));
    if (config.trace) session.once('close', () => trace('session-close', port));
});
server.on('connection', socket => {
    const port = socket.remotePort;
    trace('connection', port);
    socket.on('error', err => trace('connection-error', port, err.message));
    if (config.trace) socket.once('close', () => trace('connection-close', port));
    if (config.phase === 'connect') {
        socket.pause();
        mark('ready');
        setTimeout(() => socket.resume(), 80);
    }
});
server.on('stream', (s, headers) => {
    const port = s.session.socket.remotePort;
    const name = headers[':path'].slice(1);
    trace('stream', port, name);
    s.on('error', err => trace('stream-error', port, [name, err.message]));
    if (config.trace) s.once('close', () => trace('stream-close', port, [name, s.rstCode]));
    const prior = name === 'prior';
    const victim = name === config.victim + '.bin';
    const head = headers[':method'] === 'HEAD';
    const range = headers.range;
    const session = s.session;
    const total = prior ? 4096 : data.length;
    const [lo, hi] = range ? range.slice(6).split('-') : ['0', ''];
    const end = hi ? Number(hi) + 1 : total;
    const response = {':status': range ? 206 : 200, 'accept-ranges': 'bytes',
                      'content-length': end - Number(lo)};
    if (config.single && !prior) {
        delete response['accept-ranges'];
        delete response['content-length'];
    }
    if (range) response['content-range'] = 'bytes ' + lo + '-' + (end-1) + '/' + total;
    if (prior && config.origin === 'known') s.on('finish', () => session.close());
    if (prior && config.zero) {
        session.settings({maxConcurrentStreams: 0});
        setTimeout(() => {
            if (!session.destroyed) session.settings({maxConcurrentStreams: config.cap});
        }, 100);
    }
    if (!prior) {
        fs.appendFileSync('requests', [name, headers[':method'], range || '-'].join(' ') + '\n');
        if (victim && config.phase === 'headers') mark('ready');
    }
    function respond() {
        if (s.closed || s.destroyed) return;
        s.respond(response);
        if (head) return s.end();
        const chunk = data.subarray(Number(lo), end);
        if (victim && config.phase === 'body' && !fs.existsSync('ready')) {
            const prefix = config.checkpoint || 16384;
            s.write(chunk.subarray(0, prefix), () => mark('ready'));
            setTimeout(() => {
                if (!s.closed && !s.destroyed) s.end(chunk.subarray(prefix));
            }, config.checkpoint ? 4500 : 300);
        } else s.end(chunk);
    }
    if (prior || config.phase === 'body') respond();
    else setTimeout(respond, config.original ? 100 : victim ? 300 : 20);
});
server.listen(0, '127.0.0.1', () => console.log(server.address().port));
"""


def parameters(index, original):
    if original:
        return dict(original=True, threads=2, count=8, victim=3, phase="immediate",
                    op="forceRemove", origin="known", cap=100, zero=False,
                    method="GET", size=1048576)
    # The first thousand cases keep the original stress matrix. Replay these
    # extra cases explicitly to exercise both disk cleanup paths.
    if 1000 <= index < 1008:
        op = ("shutdown", "shutdown", "pause", "forcePause",
              "remove", "forceRemove", "pause", "forcePause")[index - 1000]
        return dict(original=False, count=8, victim=3, phase="body", op=op,
                    threads=1 if index % 2 == 0 else 4, origin="warm", cap=100,
                    method="GET", zero=False, size=131072, single=index < 1006,
                    checkpoint=32768 if index >= 1006 else 0)
    # Keep the reproducing cases stable, then vary each dimension independently.
    rng = random.Random(73100 + index)

    def pick(values, position):
        return values[position % len(values)] if index < 100 else rng.choice(values)

    count = pick((4, 8, 16, 32), index // 5)
    phase = pick(("immediate", "connect", "headers", "body"), index + index // 5)
    zero = index % 17 == 0
    origin = pick(("cold", "warm", "known"), index // 4 + index)
    if zero:
        phase, origin = "immediate", "warm"
    elif phase == "connect":
        origin = "cold"
    return dict(original=False, count=count, threads=pick((1, 2, 4, 8, 0), index + index // 20),
                victim=pick((0, count // 2, count - 1), index // 5 + index),
                op=("forceRemove", "remove", "pause", "forcePause", "shutdown")[index % 5],
                origin=origin, cap=pick((1, 4, 100), index // 7 + index), zero=zero,
                method=pick(("GET", "HEAD", "Range"), index // 11 + index),
                phase=phase, size=131072)


# Keep the port reserved in the test runner between bind(0) and RPC startup.
# Give each process its own token too, so a different listener cannot run its RPCs.
STARTING_PORTS = set()
PORT_LOCK = threading.Lock()


@contextmanager
def rpc_port():
    with PORT_LOCK:
        while True:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            if port not in STARTING_PORTS:
                STARTING_PORTS.add(port)
                break
    try:
        yield port
    finally:
        with PORT_LOCK:
            STARTING_PORTS.remove(port)


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def connect(client, port):
    end = time.monotonic() + 8
    while time.monotonic() < end:
        check(client.poll() is None, "RPC startup failed")
        # On loopback a socket can connect to itself if the OS assigns the
        # target port as its source before the RPC server has started listening.
        sock = socket.socket()
        try:
            sock.bind(("127.0.0.1", 0))
            with PORT_LOCK:
                if sock.getsockname()[1] in STARTING_PORTS:
                    sock.close()
                    continue
            sock.settimeout(0.1)
            sock.connect(("127.0.0.1", port))
        except OSError:
            sock.close()
            time.sleep(0.01)
            continue
        sock.settimeout(12)
        return websocket.create_connection(f"ws://127.0.0.1:{port}/jsonrpc", socket=sock, timeout=12)
    raise TimeoutError("RPC startup")


def exercise(ws, folder, origin, case, secret):
    victim = case["victim"]
    count = case["count"]
    op = case["op"]
    paused = op in ("pause", "forcePause")
    stop_event = "aria2.onDownloadPause" if paused else "aria2.onDownloadStop"
    gids, completed, replies = {}, set(), {}
    stopped = None

    def send(key, method, *params):
        ws.send(json.dumps(dict(jsonrpc="2.0", id=key, method="aria2." + method,
                                params=["token:" + secret, *params])))

    def receive():
        nonlocal stopped
        data = ws.recv()
        if not data:
            raise websocket.WebSocketConnectionClosedException("RPC closed")
        msg = json.loads(data)
        check("error" not in msg and msg.get("method") != "aria2.onDownloadError", msg)
        if "id" in msg:
            key = msg["id"]
            replies[key] = msg["result"]
            if isinstance(key, int):
                gids[msg["result"]] = key
        else:
            gid = msg["params"][0]["gid"]
            if msg["method"] == "aria2.onDownloadComplete":
                completed.add(gid)
            if msg["method"] == stop_event and gid == replies.get(victim):
                stopped = time.perf_counter()

    if case["origin"] != "cold":
        send("prime", "addUri", [origin + "prior"], {"use-head": "false"})
        while replies.get("prime") not in completed:
            receive()
        completed.clear()
        if case["origin"] == "known":
            time.sleep(0.1)

    for index in range(count):
        name = f"{index}.bin"
        if case["method"] == "Range":
            # A v1 control file marks the first 32 KiB piece as committed.
            (folder / name).write_bytes(b"k" * 32768)
            (folder / (name + ".aria2")).write_bytes(
                struct.pack(">HIIIQQIBI", 1, 0, 0, 32768, case["size"], 0, 1, 0x80, 0))
        send(index, "addUri", [origin + name])
    while victim not in replies:
        receive()
    if case["phase"] != "immediate":
        deadline = time.monotonic() + 6
        while not (folder / "ready").exists():
            check(time.monotonic() < deadline, "peer did not reach cancellation point")
            time.sleep(0.002)
    checkpoint = case.get("checkpoint")
    if checkpoint:
        # Peer write completion alone does not guarantee the client consumed it.
        deadline = time.monotonic() + 3
        while True:
            send("progress", "tellStatus", replies[victim], ["completedLength"])
            while "progress" not in replies:
                receive()
            if int(replies.pop("progress")["completedLength"]) == checkpoint:
                break
            check(time.monotonic() < deadline, "client did not receive the first piece")
            time.sleep(0.01)
    started = time.perf_counter()
    if op == "shutdown":
        send("cancel", op)
        # The RPC listener may close before the shutdown reply is flushed.
        # run() still requires the child to exit normally before the deadline.
        try:
            while "cancel" not in replies:
                receive()
        except (ConnectionResetError, websocket.WebSocketConnectionClosedException):
            return dict(verified=0, shutdown_reply=False)
        check(replies["cancel"] == "OK", replies["cancel"])
        return dict(verified=0, shutdown_reply=True)
    send("cancel", op, replies[victim])
    while "cancel" not in replies or stopped is None or len(completed) < count - 1:
        receive()
    check(replies["cancel"] == replies[victim], replies)
    check({gids[gid] for gid in completed} == set(range(count)) - {victim}, completed)
    requests = (folder / "requests").read_text().splitlines()
    attempts = [r for r in requests if r.startswith(f"{victim}.bin ")]
    check(len(set(attempts)) == len(attempts), ("unexpected retry", attempts))
    if case["method"] == "Range":
        check(any("bytes=32768-" in r for r in requests), requests)
    if case["method"] == "HEAD":
        check(any(" HEAD " in r for r in requests), requests)
    resumed_path = None
    if paused:
        send("resume", "unpause", replies[victim])
        while "resume" not in replies or replies[victim] not in completed:
            receive()
        # If the pause preceded the first checkpoint, the scheduler can choose
        # a new name to avoid overwriting the original empty destination.
        send("status", "tellStatus", replies[victim], ["files", "status"])
        while "status" not in replies:
            receive()
        status = replies["status"]
        check(status["status"] == "complete" and len(status["files"]) == 1, status)
        resumed_path = (folder / status["files"][0]["path"]).resolve()
        check(resumed_path.parent == folder.resolve(), resumed_path)
        if checkpoint:
            after = (folder / "requests").read_text().splitlines()[len(requests):]
            check(after == [f"{victim}.bin GET bytes={checkpoint}-"], after)
    send("check", "getGlobalStat")
    while "check" not in replies:
        receive()
    stats = replies["check"]
    check(int(stats["numActive"]) == int(stats["numWaiting"]) == 0, stats)
    expected = hashlib.sha256(b"k" * case["size"]).digest()
    for gid in completed:
        path = resumed_path if gids[gid] == victim else folder / f"{gids[gid]}.bin"
        check(path.stat().st_size == case["size"] and
              hashlib.sha256(path.read_bytes()).digest() == expected, path.name)
    send("end", "shutdown")
    return dict(verified=len(completed), stop_ms=1000 * (stopped - started),
                victim_requests=len(attempts),
                renamed=bool(resumed_path and resumed_path.name != f"{victim}.bin"))


def run(binary, root, index, case):
    result = dict(index=index, **case)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        secret = secrets.token_hex(16)
        args = [binary, "--no-conf", "--no-netrc", "--no-proxy=127.0.0.1",
                "--check-certificate=false", "--quiet", "--enable-rpc",
                f"--rpc-secret={secret}",
                f"--io-threads={case['threads']}", "-s1", "-x1", f"-j{case['count']}",
                "--enable-http2=true", "--enable-http3=false",
                "--use-head=" + str(case["method"] == "HEAD").lower(),
                "--dir=.", "--resume-db=resume.db", "--file-allocation=none",
                "--max-tries=1", "--connect-timeout=4", "--timeout=5"]
        if case["method"] == "Range" or case.get("checkpoint"):
            args.append("--continue=true")
        peer = subprocess.Popen(["node", "-e", PEER, json.dumps(case)], cwd=tmp,
                                stdout=subprocess.PIPE, text=True)
        client = ws = None
        try:
            origin = f"https://127.0.0.1:{int(peer.stdout.readline())}/"
            with rpc_port() as port:
                result["rpc_port"] = port
                client = subprocess.Popen([*args, f"--rpc-listen-port={port}"],
                                          cwd=tmp, stdout=subprocess.DEVNULL)
                ws = connect(client, port)
            result.update(exercise(ws, Path(tmp), origin, case, secret))
            ws.close(timeout=0.01)
            result["exit"] = client.wait(10)
            check(result["exit"] in ((0, 7) if case["op"] == "shutdown" else (0,)), result["exit"])
        except Exception as error:
            result["failure"] = repr(error).replace(secret, "<rpc-secret>")
            if client:
                try:
                    result["exit"] = client.wait(1)
                except subprocess.TimeoutExpired:
                    result["exit"] = None
        finally:
            if ws:
                ws.close(timeout=0.01)
            for proc in client, peer:
                if proc and proc.poll() is None:
                    proc.kill()
                    proc.wait()
            peer.stdout.close()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--original", type=int, default=1)
    parser.add_argument("--extended", type=int, help="number of generated scenarios")
    parser.add_argument("--cases", type=int, nargs="+", help="replay specific extended indices")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--start", type=int, default=0)
    args = parser.parse_args()
    openssl = shutil.which("openssl")
    if not openssl:
        candidate = Path(sys.prefix) / "Library" / "bin" / "openssl.exe"
        if candidate.is_file():
            openssl = str(candidate)
    if not (websocket and hasattr(websocket, "create_connection") and shutil.which("node") and openssl):
        print("Local HTTP/2 test needs websocket-client, Node.js and openssl")
        return 77
    os.environ["NO_PROXY"] = "127.0.0.1"
    binary = args.binary.resolve()
    failures = 0
    indices = args.cases
    if indices is None:
        if args.extended is None:
            # Replay the failing cold TLS, resume and shutdown schedules in CTest.
            indices = [0, 1, 2, 4, 8, 10, 24, 28, 30, 49, 53, 58, 68, 70, 74, 79,
                       159, 264, 329, 534, 564, 679, 804, *range(1000, 1008)]
        else:
            indices = range(args.start, args.start + args.extended)
    with tempfile.TemporaryDirectory() as root:
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem"],
                       env={**os.environ, "OPENSSL_CONF": os.devnull}, cwd=root,
                       check=True, stderr=subprocess.PIPE)
        with ThreadPoolExecutor(max_workers=args.jobs) as workers:
            originals = range(args.start, args.start + args.original)
            for original, cases in [(True, originals), (False, indices)]:
                def trial(i):
                    return run(binary, root, i, parameters(i, original))

                for result in workers.map(trial, cases):
                    print(json.dumps(result), flush=True)
                    failures += "failure" in result
    return int(failures != 0)


if __name__ == "__main__":
    sys.exit(main())
