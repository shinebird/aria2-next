"""Native HTTPS announces against local TLS servers and an independent seed."""
from contextlib import contextmanager
import http.server
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading

from BtBackendTest import (MeteredSeed, NATIVE, announce_list, engine, resume, source,
                           status, verify, wait)
from BtSwarmTest import Tracker, Tracker6


def certificate(root, name, names):
    cert, key = root / (name + ".pem"), root / (name + ".key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=" + names,
                    "-keyout", key, "-out", cert], env={**os.environ, "OPENSSL_CONF": os.devnull},
                   check=True, stderr=subprocess.PIPE)
    return cert, key


@contextmanager
def secure(job, pair, host="127.0.0.1", tls12=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*pair)
    if tls12:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    names, requests, failures = [], [], []
    context.set_servername_callback(lambda sock, name, ctx: names.append(name))

    class Handler(Tracker):
        def do_GET(self):
            requests.append((self.path, self.headers))
            super().do_GET()

    # Bind the preferred localhost family so a failed first connect cannot
    # consume the one-second budget for completed/stopped on Windows.
    bind = socket.getaddrinfo(host, 0, type=socket.SOCK_STREAM)[0][4][0]
    assert bind in ("127.0.0.1", "::1"), bind

    class Server(Tracker6 if bind == "::1" else http.server.ThreadingHTTPServer):
        def finish_request(self, request, address):
            # Handshake errors are expected for untrusted roots, bad names and TLS floors.
            request.settimeout(8)
            try:
                with context.wrap_socket(request, server_side=True) as conn:
                    super().finish_request(conn, address)
            except (ssl.SSLError, ConnectionError) as exc:
                failures.append(str(exc))

    with Server((bind, 0), Handler) as server:
        server.jobs = [job]
        server.names, server.requests, server.failures = names, requests, failures
        server.authority = f"{'[::1]' if host == '::1' else host}:{server.server_port}"
        server.url = f"https://{server.authority}/private%20path/0?fixture=a%2Bb"
        worker = threading.Thread(target=server.serve_forever, args=(.03,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def add(job, call, *urls):
    announce_list(job, [[url] for url in urls])
    gid = job.add(call)
    assert call("tellStatus", gid, ["btBackend"]) == {"btBackend": "native"}
    return gid


def check_requests(server, name):
    assert server.requests and not server.failures, (server.names, server.failures)
    assert server.names == [name] * len(server.requests), server.names
    for path, headers in server.requests:
        assert path.startswith("/private%20path/0?fixture=a%2Bb&info_hash="), path
        assert headers["Host"] == server.authority, headers
        assert not any(k in headers for k in ("Authorization", "Cookie", "X-Download")), headers


def handoff(root, pair):
    folder = root / "seed"
    with source(folder, "empty") as job, secure(job, pair, "localhost") as server:
        seed = MeteredSeed(job, "127.0.0.1", "plain")
        job.seeds.append(seed)
        with engine(folder, "--bt-backend=native", "--seed-time=1", f"--ca-certificate={pair[0]}",
                    "--tls-split-client-hello=64", "--tls-split-mode=record",
                    "--http-user=fixture", "--http-passwd=fixture", "--header=X-Download: private",
                    "--header=Cookie: fixture=1") as (call, _):
            gid = add(job, call, server.url)
            wait(lambda: seed.requests and len(job.events) >= 2, 8)
            assert job.events[1][0] == "update", job.events
            seed.commands.put("finish")
            wait(lambda: resume.seeding(call, gid), 8)
            wait(lambda: ("update", len(job.data), 0) in job.events, 6)
            call("pause", gid)
            wait(lambda: status(call, gid, "paused"), 4)
            events = [event for event, _, _ in job.events]
            assert events.count("started") == events.count("completed") == 1, events
            assert events[-1] == "stopped" and len(events) == len(server.requests), events
            check_requests(server, "localhost")
            verify(folder / "source.bin", job.data)
            print("HTTPS download and seed", events, flush=True)


def transfer(root, pair, case, host="127.0.0.1"):
    folder = root / case
    with source(folder) as job, secure(job, pair, host, case == "tls-floor") as server:
        args = [] if case in ("untrusted", "unchecked") else [f"--ca-certificate={pair[0]}"]
        urls = [server.url]
        if case in ("untrusted", "name-mismatch", "tls-floor"):
            urls.append(job.url)
            if case == "tls-floor":
                args.append("--min-tls-version=TLSv1.3")
        elif case == "unchecked":
            args.append("--check-certificate=false")
        elif case == "http-first":
            urls.insert(0, job.url)
            args = [f"--ca-certificate={root / 'absent.pem'}"]
        elif case == "ipv6":
            args.extend(["--tls-split-client-hello=64", "--tls-split-mode=tcp"])
            urls.insert(0, job.url + "-fail")
            original = job.announce

            def announce(values, tracker):
                if values["fixture"] == ["643-fail"]:
                    return {b"failure reason": b"unavailable"}
                return original(values, tracker)

            job.announce = announce
        with engine(folder, *NATIVE, *args) as (call, _):
            gid = add(job, call, *urls)
            wait(lambda: status(call, gid, "complete"), 9)
            verify(folder / "source.bin", job.data)
            job.check_transfer(len(job.data))
            if case == "http-first":
                assert not (server.requests or server.names or server.failures)
            elif urls[-1] == job.url:
                wait(lambda: server.failures, 3)
                assert not server.requests, server.requests
            else:
                check_requests(server, None)
                assert len(server.requests) == len(job.events)
            print("HTTPS tracker", case, flush=True)


def dictionary_names(root, pair):
    folder = root / "dictionary-names"
    with source(folder) as job, secure(job, pair, "::1") as server:
        original = job.announce

        def announce(values, tracker):
            original(values, tracker)
            port = job.seeds[0].port
            return {b"interval": 1, b"peers": [{b"ip": b"localhost", b"port": port},
                                               {b"ip": b"LOCALHOST", b"port": port}]}

        job.announce = announce
        with engine(folder, *NATIVE, f"--ca-certificate={pair[0]}") as (call, _):
            gid = add(job, call, "wss://[::1]:1/unused", server.url)
            state = wait(lambda: status(call, gid, "complete"), 10)
            assert state["bittorrent"]["skippedTrackers"] == ["wss://[::1]:1/unused"]
            assert job.seeds[0].connections == 1
            check_requests(server, None)
            job.check_transfer(len(job.data))
            verify(folder / "source.bin", job.data)
            print("HTTPS tracker with dictionary host names", flush=True)


def stalled_response(root, pair):
    folder = root / "no-response"
    with source(folder) as job, secure(job, pair) as server:
        entered, release = threading.Event(), threading.Event()
        original = job.announce

        def announce(values, tracker):
            reply = original(values, tracker)
            if tracker is server:
                entered.set()
                release.wait(10)
            return reply

        job.announce = announce
        with engine(folder, *NATIVE, f"--ca-certificate={pair[0]}",
                    "--bt-tracker-timeout=20") as (call, _):
            gid = add(job, call, server.url, job.url)
            try:
                assert entered.wait(6), server.failures
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"), 3)
                assert job.events == [("started", 0, len(job.data))], job.events
            finally:
                release.set()
        print("paused while waiting for HTTPS response", flush=True)


def stalled(root, action, mode):
    folder = root / action
    with source(folder) as job, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(6)
        url = f"https://127.0.0.1:{listener.getsockname()[1]}/announce"
        seconds = 1 if action == "timeout" else 20
        with engine(folder, *NATIVE, f"--bt-tracker-timeout={seconds}",
                    f"--bt-tracker-connect-timeout={seconds}", "--tls-split-client-hello=64",
                    f"--tls-split-mode={mode}") as (call, _):
            gid = add(job, call, url, job.url)
            with listener.accept()[0] as sock:
                sock.settimeout(4)
                with sock.makefile("rb") as incoming:
                    header = incoming.read(5)
                    assert len(header) == 5 and header[0] == 22, header
                    # TCP write boundaries are not visible to the receiving application.
                    length = int.from_bytes(header[3:], "big")
                    assert (length == 64 if mode == "record" else length > 64), length
                    if action == "timeout":
                        wait(lambda: status(call, gid, "complete"), 6)
                        job.check_transfer(len(job.data))
                        verify(folder / "source.bin", job.data)
                    else:
                        call(action, gid)
                        expected = "paused" if action == "pause" else "removed"
                        wait(lambda: status(call, gid, expected), 3)
                        assert not job.events, job.events
            print("stalled TLS handshake", mode, action, flush=True)


def https_proxy_split(root, pair):
    from BtBackendTest import _relay
    folder = root / "https-proxy-split"
    seen_records, connect_targets = [], []
    stop = threading.Event()
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    srv.settimeout(.05)

    def handle(conn):
        with conn:
            conn.settimeout(8)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            head, rest = buf.split(b"\r\n\r\n", 1)
            line = head.split(b"\r\n", 1)[0].decode()
            method, target, _ = line.split(" ", 2)
            assert method == "CONNECT", line
            host, port_s = target.rsplit(":", 1)
            connect_targets.append((host, int(port_s)))
            with socket.create_connection((host, int(port_s)), timeout=5) as upstream:
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                first = rest
                while len(first) < 5:
                    chunk = conn.recv(64)
                    if not chunk:
                        return
                    first += chunk
                assert first[0] == 0x16, first[:5]
                seen_records.append(int.from_bytes(first[3:5], "big"))
                upstream.sendall(first)
                _relay(conn, upstream)

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with source(folder, "empty") as job, secure(job, pair, "localhost") as server:
            seed = MeteredSeed(job, "127.0.0.1", "plain")
            job.seeds.append(seed)
            pport = srv.getsockname()[1]
            with engine(folder, "--bt-backend=native", "--seed-time=1",
                        f"--ca-certificate={pair[0]}",
                        f"--https-proxy=http://127.0.0.1:{pport}",
                        "--tls-split-client-hello=64",
                        "--tls-split-mode=record") as (call, _):
                gid = add(job, call, server.url)
                wait(lambda: seed.requests and len(job.events) >= 1, 8)
                seed.commands.put("finish")
                wait(lambda: resume.seeding(call, gid), 8)
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"), 4)
                assert connect_targets and seen_records, (connect_targets, seen_records)
                assert all(r == 64 for r in seen_records), seen_records
                check_requests(server, "localhost")
                verify(folder / "source.bin", job.data)
                print("HTTPS proxy + TLS ClientHello split (64B) download and seed passed", seen_records, flush=True)
    finally:
        stop.set()
        srv.close()
        thread.join(2)


if __name__ == "__main__":
    if not shutil.which("openssl"):
        print("OpenSSL CLI unavailable for temporary certificates")
        raise SystemExit(77)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        pair = certificate(root, "loopback", "DNS:localhost,IP:127.0.0.1,IP:::1")
        handoff(root, pair)
        https_proxy_split(root, pair)
        transfer(root, pair, "ipv6", "::1")
        for case in ("ipv4", "untrusted", "tls-floor", "unchecked", "http-first"):
            transfer(root, pair, case)
        transfer(root, certificate(root, "dns", "DNS:localhost"), "name-mismatch")
        dictionary_names(root, pair)
        stalled_response(root, pair)
        stalled(root, "pause", "record")
        stalled(root, "remove", "tcp")
        stalled(root, "timeout", "record")
