"""Exercise the installed CLI semantics against loopback fixtures."""
import contextlib
import gzip
import hashlib
import http.client
import http.server
import json
from pathlib import Path
import os
import re
import shutil
import signal
import socket
import sqlite3
import struct
import time
import subprocess
import sys
import tempfile
import threading

EXE = Path(sys.argv[1]).resolve()
DATA = bytes(range(256)) * 4096
PARTIAL_BYTES = 256 * 1024
THIRD = threading.Event()
SLOW = threading.Event()
PARTIAL_RANGES = []
PROBES = []
CAPTURED_HEADERS = {}
RELEASE = threading.Event()


class Handler(http.server.BaseHTTPRequestHandler):
    def serve(self, body):
        if self.path == "/missing":
            self.send_error(404)
            return
        if self.path == "/stall":
            RELEASE.wait(16)
            return
        if self.path in ("/legacy-ok", "/legacy-ctrl", "/legacy-conf"):
            CAPTURED_HEADERS[self.path] = {k.lower(): v for k, v in self.headers.items()}
        start, end = 0, len(DATA) - 1
        ranges = self.headers.get("Range")
        if ranges:
            first, _, last = ranges.removeprefix("bytes=").partition("-")
            start = int(first)
            end = int(last) if last else end
            if self.path == "/legacy-ctrl":
                PARTIAL_RANGES.append(start)
        self.send_response(206 if ranges else 200)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(end - start + 1))
        if ranges:
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(DATA)}")
        self.end_headers()
        if body:
            if self.path == "/first" and not THIRD.wait(5):
                return
            if self.path == "/third":
                THIRD.set()
            if self.path == "/partial":
                PARTIAL_RANGES.append(start)
                if not SLOW.is_set():
                    self.wfile.write(DATA[start:start + PARTIAL_BYTES])
                    self.wfile.flush()
                    SLOW.wait()  # Released by interrupt_partial even if the client fails.
                    return
            self.wfile.write(DATA[start:end + 1])

    def do_GET(self):
        self.serve(True)

    def do_HEAD(self):
        PROBES.append(self.path)
        self.serve(False)

    def log_message(self, *args):
        pass


def command(*args, directory="."):
    return [str(EXE), "--no-conf", "--no-proxy=127.0.0.1,localhost", "--resume-db=resume.db",
            f"--dir={directory}", "--file-allocation=none", "--max-tries=1", *args]


def checkpoint(root, target):
    uri = (root / "resume.db").as_uri() + "?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=0.2)) as db:
        rows = db.execute("SELECT downloaded_bytes FROM tasks WHERE primary_path=?",
                          (str(target),)).fetchall()
    assert len(rows) <= 1, (target, rows)
    return rows[0][0] if rows else None


def stop_after_progress(proc, con, root, targets, session):
    expected = {path: PARTIAL_BYTES for path in targets}
    deadline = time.monotonic() + 12
    progress = {}
    saved = None

    def rpc(method, *params):
        request = {"jsonrpc": "2.0", "id": 1, "method": "aria2." + method,
                   "params": ["token:local", *params]}
        con.request("POST", "/jsonrpc", json.dumps(request))
        reply = json.loads(con.getresponse().read())
        assert "error" not in reply, (method, reply)
        return reply["result"]

    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(("Early exit", proc.returncode, progress))
        if con.sock is None:
            # Only retry connection setup. A failed RPC must fail the test.
            try:
                con.connect()
            except (ConnectionRefusedError, TimeoutError):
                time.sleep(.05)
                continue
            con.sock.settimeout(2)
        active = rpc("tellActive", ["files", "completedLength"])
        progress = {Path(s["files"][0]["path"]): int(s["completedLength"]) for s in active}
        if progress == expected:
            # With the default cache, these bytes may only reach disk on shutdown.
            if not session:
                break
            # The uncached case also exercises periodic persistence before shutdown.
            saved = checkpoint(root, targets[0])
            done = rpc("tellStopped", 0, 1, ["status", "files"])
            if (saved == PARTIAL_BYTES and done and done[0]["status"] == "complete"
                    and Path(done[0]["files"][0]["path"]) == root / "small.bin"):
                break
        time.sleep(.05)
    else:
        raise AssertionError(("Timed out waiting for partial downloads", expected, progress, saved))

    result = rpc("shutdown")
    assert result == "OK", result
    code = proc.wait(timeout=8)
    assert code == 7, code


def interrupt_partial(root, jobs, targets, *args, session=False):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    cmd = command("-i-", "--enable-rpc", "--rpc-listen-all=false", "--rpc-secret=local",
                  f"--rpc-listen-port={port}", *args)
    PARTIAL_RANGES.clear()
    SLOW.clear()
    try:
        with subprocess.Popen(cmd, cwd=root, stdin=subprocess.PIPE) as proc:
            try:
                with proc.stdin:
                    proc.stdin.write(jobs.encode())
                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=0.1)) as con:
                    stop_after_progress(proc, con, root, targets, session)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
    finally:
        SLOW.set()


def exercise(root, base):
    def cli(*args, expected=0, directory=".", **kwargs):
        proc = subprocess.run(command(*args, directory=directory), cwd=root,
                              capture_output=True, timeout=12, **kwargs)
        assert proc.returncode == expected, (proc.returncode, proc.stdout, proc.stderr)

    checksum = hashlib.sha256(DATA).hexdigest()

    def entry(name):
        return f"{base}/{name}\n  out={name}.bin\n  checksum=sha-256={checksum}\n"

    tasks = entry("first") + entry("second") + entry("third")
    (root / "list.gz").write_bytes(gzip.compress(tasks.encode()))
    cli("-j2", "-i", "list.gz", "--out=global.bin", "--save-session=done",
        "--server-stat-of=stats")
    assert THIRD.is_set() and not (root / "global.bin").exists()
    assert (root / "done").read_bytes() == b""
    assert "host=127.0.0.1" in (root / "stats").read_text()
    for name in ("first", "second", "third"):
        assert (root / (name + ".bin")).read_bytes() == DATA

    for threads, concurrency in ((None, 6), (0, 6), (0, 1), (1, 6), (2, 6), (4, 6)):
        label = f"{threads}-{concurrency}"
        log_path = root / f"threads-{label}.log"
        jobs = "".join(entry(f"thread-{label}-{i}") for i in range(6))
        options = [] if threads is None else [f"--io-threads={threads}", "--blocking-threads=0"]
        cli(*options, f"-j{concurrency}", "-i-", "--log=" + str(log_path),
            "--log-level=debug", input=jobs.encode())
        ids = re.findall(r"Download [0-9a-f]+ on I/O thread (\d+)", log_path.read_text())
        expected = threads or min(concurrency, os.cpu_count() or 1)
        assert len(ids) == 6 and len(set(ids)) == expected, (label, expected, ids)

    cli("--out=mirror.bin", base + "/missing", base + "/mirror")
    assert (root / "mirror.bin").read_bytes() == DATA
    cli("-i-", "--save-session=pending", expected=3,
        input=(f"{base}/missing\n  gid=1111111111111111\n" + entry("other")).encode())
    saved = (root / "pending").read_text()
    assert "1111111111111111" in saved and "/other" not in saved
    cli("-i", "pending", expected=3)
    cli("-i-", "--deferred-input=true", input=gzip.compress(entry("stdin").encode()))
    assert (root / "stdin.bin").read_bytes() == DATA

    cli("-j1", "-i-", "--stop=1", "--save-session=interrupted", expected=7,
        input=(entry("stall") + entry("waiting")).encode())
    cli("--io-threads=2", "-j2", "-i-", "--stop=1", expected=7,
        input=(entry("stall") + entry("stall").replace("out=stall.bin", "out=stall2.bin")).encode())
    saved = (root / "interrupted").read_text()
    assert "/stall" in saved and "/waiting" in saved and saved.count("gid=") == 2

    target = root / "partial.bin"
    interrupt_partial(root, entry("small") + entry("partial"), [target], "--blocking-threads=1",
                      "--io-threads=2", "-j2", "--disk-cache=0", "--auto-save-interval=1",
                      "--save-session=resume.txt", session=True)
    assert (root / "small.bin").read_bytes() == DATA
    offset = checkpoint(root, target)
    assert offset == PARTIAL_BYTES and target.read_bytes() == DATA[:offset], (target, offset)
    PARTIAL_RANGES.clear()
    cli("-i", "resume.txt")
    assert PARTIAL_RANGES == [offset] and target.read_bytes() == DATA, PARTIAL_RANGES

    # Restart with fresh GIDs, without a session file. All paths name the same
    # output on both launches, including when the directory spelling changes.
    cases = [("relative.bin", ".", "."),
             ("to-relative.bin", root / "nested", "./nested"),
             ("to-absolute.bin", "nested/.", root / "nested")]
    jobs = "".join(f"{base}/partial\n  dir={directory}\n  out={name}\n"
                   for name, directory, _ in cases)
    interrupt_partial(root, jobs, [root / directory / name for name, directory, _ in cases], "-j3")
    for name, directory, restart_dir in cases:
        target = root / directory / name
        offset = checkpoint(root, target)
        assert offset == PARTIAL_BYTES and target.read_bytes() == DATA[:offset], (target, offset)
        if name == "relative.bin":
            # An unrelated URL of the same length must still get a new file.
            partial = target.read_bytes()
            cli("--continue=true", "--out=" + name, base + "/unrelated")
            renamed = root / (name + ".1")
            assert target.read_bytes() == partial and renamed.read_bytes() == DATA
            renamed.unlink()
        PARTIAL_RANGES.clear()
        cli("--continue=true", "--out=" + name, base + "/partial", directory=restart_dir)
        assert PARTIAL_RANGES == [offset], (target, offset, PARTIAL_RANGES)
        assert target.read_bytes() == DATA and not (target.parent / (name + ".1")).exists()

    stamp = int(time.time())
    (root / "profile").write_text(f"host=localhost, protocol=http, dl_speed=9999, last_updated={stamp}, counter=2, status=OK\n")
    alternate = base.replace("127.0.0.1", "localhost")
    for selector, chosen in (("feedback", "preferred"), ("adaptive", "preferred"), ("inorder", "original")):
        PROBES.clear()
        cli("--split=1", "--use-head=true", "--server-stat-if=profile", "--uri-selector=" + selector,
            "--out=" + selector + ".bin", base + "/original", alternate + "/preferred")
        assert PROBES[0] == "/" + chosen, PROBES
    cli("-Z", "-j2", base + "/sequential-a", base + "/sequential-b")
    for name in ("sequential-a", "sequential-b"):
        assert (root / name).read_bytes() == DATA
    cli("-i-", expected=28, input=((entry("a") + "  gid=123456789abcdeff\n") +
                                   (entry("b") + "  gid=123456789abcdeff\n")).encode())

    started = time.monotonic()
    cli("--io-threads=2", "-i-", "-j2", "--max-overall-download-limit=1M", input=(entry("limit1") + entry("limit2")).encode())
    assert time.monotonic() - started >= 1.4

    cli("--io-threads=2", "-i-", "-j2", "--allow-overwrite=true", "--auto-file-renaming=false", expected=11,
        input=(f"{base}/one\n  out=same.bin\n  max-download-limit=512K\n"
               f"{base}/two\n  out=same.bin\n  max-download-limit=512K\n").encode())
    assert (root / "same.bin").read_bytes() == DATA

    recorder = Path(sys.argv[2]).resolve()
    env = os.environ.copy()
    env["PATH"] = str(EXE.parent) + os.pathsep + env.get("PATH", "")
    complete = root / ("hook complete" + recorder.suffix)
    fallback = root / ("hook stop" + recorder.suffix)
    shutil.copy2(recorder, complete)
    shutil.copy2(recorder, fallback)
    gid = "a123456789abcdef"
    cli("--gid=" + gid, "--out=\u4e0b\u8f7d file.bin", "--on-download-complete=" + str(complete),
        "--on-download-stop=" + str(fallback), base + "/success", env=env)
    log = root / ("hook complete-" + gid + ".log")
    for _ in range(80):
        if log.exists() and log.stat().st_size:
            break
        time.sleep(0.05)
    count, path = log.read_text(encoding="utf-8").rstrip().split("\t")
    assert count == "1" and Path(path).name == "\u4e0b\u8f7d file.bin"
    assert not (root / ("hook stop-" + gid + ".log")).exists()
    cli("--gid=" + gid, "--on-download-stop=" + str(fallback), base + "/missing", expected=3, env=env)
    stop_log = root / ("hook stop-" + gid + ".log")
    for _ in range(80):
        if stop_log.exists() and stop_log.stat().st_size:
            break
        time.sleep(0.05)
    assert len(stop_log.read_text().splitlines()) == 1

    proc = subprocess.Popen([str(EXE), "--no-conf", "-i-", "--stop=1", "--resume-db=resume.db"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, cwd=root)
    try:
        assert proc.wait(timeout=7) == 7
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.communicate()

    # --parameterized-uri / -P expands brace sets and numeric ranges into separate downloads with -Z.
    param_dir = root / "param"
    param_dir.mkdir(exist_ok=True)
    res_param = subprocess.run(
        command("-P", "-Z", f"{base}/p{{a,b}}.bin", directory=param_dir),
        cwd=root, capture_output=True, text=True, timeout=15,
    )
    assert res_param.returncode == 0, (res_param.stdout, res_param.stderr)
    assert (param_dir / "pa.bin").read_bytes() == DATA
    assert (param_dir / "pb.bin").read_bytes() == DATA

    # --stop-with-process exits cleanly when the watched PID terminates (even with --quiet).
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        watch_port = probe.getsockname()[1]
    sentinel = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
    try:
        with subprocess.Popen(
            command("--quiet", "--enable-rpc", "--rpc-listen-all=false",
                    f"--rpc-listen-port={watch_port}", f"--stop-with-process={sentinel.pid}"),
            cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as watcher:
            time.sleep(0.3)
            assert watcher.poll() is None, watcher.returncode
            sentinel.terminate()
            sentinel.wait(timeout=5)
            code = watcher.wait(timeout=7)
            assert code == 0, code
    finally:
        if sentinel.poll() is None:
            sentinel.kill()
            sentinel.wait()

    check_legacy_session(root, base, cli)


def make_legacy_aria2_v1(piece_len, total_len, completed_pieces):
    num_pieces = (total_len + piece_len - 1) // piece_len
    bf_len = (num_pieces + 7) // 8
    bf = bytearray(bf_len)
    for idx in range(completed_pieces):
        bf[idx // 8] |= 0x80 >> (idx % 8)
    return (
        struct.pack(">H", 1)           # version 1 (big-endian)
        + b"\x00\x00\x00\x00"          # ext (non-BT)
        + struct.pack(">I", 0)         # info_hash length
        + struct.pack(">I", piece_len) # piece length
        + struct.pack(">Q", total_len) # total length
        + struct.pack(">Q", 0)         # upload length
        + struct.pack(">I", bf_len)    # bitfield length
        + bytes(bf)                    # bitfield
        + struct.pack(">I", 0)         # num inflight pieces
    )


def check_legacy_session(root, base, cli):
    legacy_dir = root / "legacy_import"
    legacy_dir.mkdir(exist_ok=True)

    # Task C pre-populated partial file + legacy v1 .aria2 control file.
    ctrl_target = legacy_dir / "legacy-ctrl.bin"
    ctrl_file = legacy_dir / "legacy-ctrl.bin.aria2"
    ctrl_target.write_bytes(DATA[:PARTIAL_BYTES])
    ctrl_file.write_bytes(make_legacy_aria2_v1(PARTIAL_BYTES, len(DATA), 1))

    # Realistic legacy aria2.session: UTF-8 BOM, CRLF, comments, blank lines,
    # tab-separated mirrors, cumulative headers, referer containing '=', UTF-8 out with space,
    # unknown legacy option (must warn and skip, not abort), and legacy .aria2 task.
    session_file = root / "legacy.aria2.session"
    session_text = (
        "\ufeff"
        "# Legacy aria2 session export\r\n"
        "\r\n"
        f"{base}/missing\t{base}/legacy-ok\r\n"
        "  gid=b123456789abcdef\r\n"
        f"  dir={legacy_dir}\r\n"
        "  out=\u4e2d\u6587 \u6587\u4ef6.bin\r\n"
        "  header=X-Alpha: 1\r\n"
        "  header=X-Beta: 2\r\n"
        "  referer=http://example.test/page?a=1&b=2\r\n"
        "  obsolete-legacy-opt=foo\r\n"
        "\r\n"
        f"{base}/legacy-ctrl\r\n"
        "  gid=d123456789abcdef\r\n"
        f"  dir={legacy_dir}\r\n"
        "  out=legacy-ctrl.bin\r\n"
        "  continue=true\r\n"
    )
    session_file.write_bytes(session_text.encode("utf-8"))

    CAPTURED_HEADERS.clear()
    PARTIAL_RANGES.clear()
    cli("--remove-control-file=true", "-j2", "-i", str(session_file))

    ok_out = legacy_dir / "\u4e2d\u6587 \u6587\u4ef6.bin"
    assert ok_out.read_bytes() == DATA
    hdrs = CAPTURED_HEADERS.get("/legacy-ok", {})
    assert hdrs.get("x-alpha") == "1", hdrs
    assert hdrs.get("x-beta") == "2", hdrs
    assert hdrs.get("referer") == "http://example.test/page?a=1&b=2", hdrs

    assert ctrl_target.read_bytes() == DATA
    assert PARTIAL_BYTES in PARTIAL_RANGES, PARTIAL_RANGES
    assert not ctrl_file.exists(), "Expected legacy .aria2 control file to be removed"

    # Paused entry preserved across --save-session round-trip.
    paused_session = root / "legacy-paused.session"
    saved_paused = root / "legacy-paused-saved.session"
    paused_session.write_bytes(
        (
            "\ufeff# Paused entry\r\n"
            f"{base}/stall\r\n"
            "  gid=c123456789abcdef\r\n"
            "  out=paused-legacy.bin\r\n"
            "  pause=true\r\n"
        ).encode("utf-8")
    )
    cli("--stop=1", "-i", str(paused_session), f"--save-session={saved_paused}", expected=7)
    saved_text = saved_paused.read_text(encoding="utf-8")
    assert "c123456789abcdef" in saved_text and "pause=true" in saved_text, saved_text

    # aria2.conf referencing input-file without passing --no-conf or -i on CLI.
    conf_session = root / "conf.session"
    conf_session.write_bytes(
        (f"{base}/legacy-conf\r\n  dir={legacy_dir}\r\n  out=from-conf.bin\r\n").encode("utf-8")
    )
    conf_file = root / "aria2.conf"
    conf_file.write_text(
        f"no-proxy=127.0.0.1,localhost\nresume-db={root / 'resume.db'}\n"
        f"file-allocation=none\ninput-file={conf_session}\n",
        encoding="utf-8",
    )
    res_conf = subprocess.run(
        [str(EXE), f"--conf-path={conf_file}"],
        cwd=root, capture_output=True, text=True, timeout=15,
    )
    assert res_conf.returncode == 0, (res_conf.stdout, res_conf.stderr)
    assert (legacy_dir / "from-conf.bin").read_bytes() == DATA


def check_interrupt(executable):
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        command = [str(executable), "--no-conf", "--no-proxy=127.0.0.1",
                   "--resume-db=resume.db", "--save-session=pending",
                   f"http://127.0.0.1:{listener.getsockname()[1]}/stalled"]
        with subprocess.Popen(command, cwd=tmp, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(5)
                    connection.recv(8192)
                    if sys.platform == "win32":
                        import ctypes
                        kernel = ctypes.windll.kernel32
                        assert kernel.SetConsoleCtrlHandler(None, True)
                        assert kernel.GenerateConsoleCtrlEvent(0, 0)
                    else:
                        proc.send_signal(signal.SIGINT)
                    out, err = proc.communicate(timeout=5)
                    assert proc.returncode == 7, (out, err)
                assert "/stalled" in (Path(tmp) / "pending").read_text()
            finally:
                if proc.poll() is None:
                    proc.kill()


if __name__ == "__main__":
    if sys.argv[-1] == "--signal":
        check_interrupt(EXE)
        sys.exit(0)
    if sys.platform == "win32":
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = 0
        subprocess.run([sys.executable, __file__, str(EXE), "--signal"], check=True,
                       creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup, timeout=15)
    else:
        check_interrupt(EXE)
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            exercise(Path(tmp), f"http://127.0.0.1:{server.server_port}")
        finally:
            RELEASE.set()
            SLOW.set()
            server.shutdown()
