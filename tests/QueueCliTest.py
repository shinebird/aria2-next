"""Exercise the installed CLI semantics against loopback fixtures."""
import contextlib
import gzip
import hashlib
import http.server
from pathlib import Path
import os
import re
import shutil
import signal
import socket
import sqlite3
import time
import subprocess
import sys
import tempfile
import threading

EXE = Path(sys.argv[1]).resolve()
DATA = bytes(range(256)) * 4096
THIRD = threading.Event()
SLOW = threading.Event()
PARTIAL_RANGES = []
PROBES = []
RELEASE = threading.Event()


class Handler(http.server.BaseHTTPRequestHandler):
    def serve(self, body):
        if self.path == "/missing":
            self.send_error(404)
            return
        if self.path == "/stall":
            RELEASE.wait(16)
            return
        start, end = 0, len(DATA) - 1
        ranges = self.headers.get("Range")
        if ranges:
            first, _, last = ranges.removeprefix("bytes=").partition("-")
            start = int(first)
            end = int(last) if last else end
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
                    self.wfile.write(DATA[start:start + 262144])
                    self.wfile.flush()
                    SLOW.wait(12)
                    return
            self.wfile.write(DATA[start:end + 1])

    def do_GET(self):
        self.serve(True)

    def do_HEAD(self):
        PROBES.append(self.path)
        self.serve(False)

    def log_message(self, *args):
        pass


def exercise(root, base):
    def cli(*args, expected=0, directory=".", **kwargs):
        proc = subprocess.run(
            [str(EXE), "--no-conf", "--no-proxy=127.0.0.1,localhost", "--resume-db=resume.db",
             f"--dir={directory}", "--file-allocation=none", "--max-tries=1", *args],
            cwd=root, capture_output=True, timeout=12, **kwargs)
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

    cli("--blocking-threads=1", "--io-threads=2", "-i-", "-j2", "--stop=2", "--disk-cache=0", "--auto-save-interval=1",
        "--save-session=resume.txt", expected=7, input=(entry("small") + entry("partial")).encode())
    SLOW.set()
    with contextlib.closing(sqlite3.connect(root / "resume.db")) as db:
        row = db.execute("SELECT downloaded_bytes FROM tasks WHERE primary_path LIKE '%partial.bin'").fetchone()
        assert row and 0 < row[0] < len(DATA), row
    cli("-i", "resume.txt")
    assert (root / "partial.bin").read_bytes() == DATA and max(PARTIAL_RANGES) > 0

    # Restart with fresh GIDs, without a session file. All paths name the same
    # output on both launches, including when the directory spelling changes.
    cases = [("relative.bin", ".", "."),
             ("to-relative.bin", root / "nested", "./nested"),
             ("to-absolute.bin", "nested/.", root / "nested")]
    jobs = "".join(f"{base}/partial\n  dir={directory}\n  out={name}\n"
                   for name, directory, _ in cases)
    SLOW.clear()
    try:
        cli("-j3", "-i-", "--stop=2", expected=7, input=jobs.encode())
    finally:
        SLOW.set()
    for name, directory, restart_dir in cases:
        target = root / directory / name
        with contextlib.closing(sqlite3.connect(root / "resume.db")) as db:
            row = db.execute("SELECT downloaded_bytes FROM tasks WHERE primary_path=?",
                             (str(target),)).fetchone()
        assert row and 0 < row[0] < len(DATA), (target, row)
        if name == "relative.bin":
            # An unrelated URL of the same length must still get a new file.
            partial = target.read_bytes()
            cli("--continue=true", "--out=" + name, base + "/unrelated")
            renamed = root / (name + ".1")
            assert target.read_bytes() == partial and renamed.read_bytes() == DATA
            renamed.unlink()
        PARTIAL_RANGES.clear()
        cli("--continue=true", "--out=" + name, base + "/partial", directory=restart_dir)
        assert PARTIAL_RANGES == [row[0]], (target, row, PARTIAL_RANGES)
        assert target.read_bytes() == DATA and not (target.parent / (name + ".1")).exists()

    stamp = int(time.time())
    (root / "profile").write_text(f"host=localhost, protocol=http, dl_speed=9999, last_updated={stamp}, counter=2, status=OK\n")
    alternate = base.replace("127.0.0.1", "localhost")
    for selector, chosen in (("feedback", "preferred"), ("adaptive", "preferred"), ("inorder", "original")):
        PROBES.clear()
        cli("--split=1", "--server-stat-if=profile", "--uri-selector=" + selector,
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
