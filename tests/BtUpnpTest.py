"""Isolated UPnP process tests. Only the fixture links the loopback route provider."""
import base64
from contextlib import contextmanager
import http.server
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from unittest.mock import patch
import urllib.parse
import xml.etree.ElementTree as ET

import BtResumeTest as resume
from BitTorrentTransferTest import ARIA, DATA, EXE, TAIL, free_port, torrent, wait
from BtContinueTest import LOCAL, add, engine, pair, seeding, serving, status, tracker
from BtDhtBackendTest import Node, jobs, settings

HOST = "127.0.0.1"
OPTION = "bt-enable-upnp"
ON = "--bt-enable-upnp=true"
LOOKUP = "GetSpecificPortMappingEntry"
ADD = "AddPortMapping"
DELETE = "DeletePortMapping"
SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
DEVICE = "urn:schemas-upnp-org:device:"
SERVICE = "urn:schemas-upnp-org:service:"


def device(kind, children, version):
    tag = f"<deviceType>{DEVICE}{kind}:{version}</deviceType>"
    return f"<device>{tag}{children}</device>"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body):
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Content-Type", "text/xml")
        self.end_headers()
        try:
            self.wfile.write(raw)
        except OSError:
            pass

    def check(self):
        assert self.client_address[0] == HOST
        for name in ("Authorization", "Cookie", "Proxy-Authorization", "X-Download"):
            assert not self.headers.get(name), self.headers
        return self.server.gateway

    def do_GET(self):
        g = self.check()
        g.gets.append(self.path)
        assert self.path == "/igd/device.xml?q=1", self.path
        if g.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", g.base + "/forbidden")
            self.end_headers()
            return
        if g.mode == "huge":
            return self.reply(200, "x" * 65537)
        if g.mode == "dtd":
            return self.reply(200, f'<!DOCTYPE root SYSTEM "{g.base}/forbidden">' + g.xml())
        self.reply(200, g.xml())

    def do_POST(self):
        g = self.check()
        if self.path == "/api/control?wan=1" and g.path == "new":
            return self.reply(404, "gone")
        assert self.path == f"/api/{g.path}?wan=1", self.path
        body = ET.fromstring(self.rfile.read(int(self.headers["Content-Length"])))
        request, = body.find(f"{{{SOAP}}}Body")
        action = request.tag.split("}")[1]
        assert self.headers["SOAPAction"] == f'"{g.service}#{action}"'
        assert request.tag == f"{{{g.service}}}{action}"
        args = {n.tag: n.text for n in request}
        key = (args["NewProtocol"], int(args["NewExternalPort"]))
        assert not args["NewRemoteHost"] and key[0] in ("TCP", "UDP")
        g.calls.append((action, key))
        if action == ADD:
            assert args["NewInternalClient"] == HOST and int(args["NewInternalPort"]) == key[1]
            assert args["NewEnabled"] == "1" and args["NewLeaseDuration"] == "3600"
            assert args["NewPortMappingDescription"].startswith("aria2-")
        if g.mode == "block" and action == LOOKUP:
            g.release.wait(6)
            return
        if g.mode == "bad" and action == LOOKUP:
            return self.reply(500, "<errorCode>714</errorCode>")
        fault, fields = g.perform(action, key, args)
        if action == ADD and g.mode == "lost":
            self.close_connection = True
            return
        if fault:
            value = ('<s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">'
                     f'<errorCode>{fault}</errorCode></UPnPError></detail></s:Fault>')
        else:
            values = "".join(f"<{k}>{v}</{k}>" for k, v in fields.items())
            value = f'<u:{action}Response xmlns:u="{g.service}">{values}</u:{action}Response>'
        self.reply(500 if fault else 200, f'<s:Envelope xmlns:s="{SOAP}">'
                   f"<s:Body>{value}</s:Body></s:Envelope>")


class Gateway:
    def __init__(self):
        self.path = "control"
        self.rows, self.calls, self.gets, self.searches, self.errors = {}, [], [], [], []
        self.mode, self.lease, self.service = "normal", 3600, SERVICE + "WANIPConnection:2"
        self.done, self.release = threading.Event(), threading.Event()

    def xml(self):
        version = self.service[-1]
        url = f"{self.path}?wan=1" if self.mode != "other" else "http://127.0.0.2/control"
        base = self.base if self.mode != "base" else "http://user@" + self.base[7:]
        service = (f"<serviceList><service><serviceType>{self.service}</serviceType>"
                   f"<controlURL>{url}</controlURL></service></serviceList>")
        child = device("WANConnectionDevice", service, version)
        wan = device("WANDevice", f"<deviceList>{child}</deviceList>", version)
        igd = device("InternetGatewayDevice", f"<deviceList>{wan}</deviceList>", version)
        return (f'<root xmlns="urn:schemas-upnp-org:device-1-0"><URLBase>{base}/api/</URLBase>'
                f'{igd}</root>')

    def perform(self, action, key, args):
        if action == LOOKUP:
            return (0, self.rows[key]) if key in self.rows else (714, {})
        if action == ADD:
            if self.mode in ("718", "725"):
                return int(self.mode), {}
            self.rows[key] = {k: args[k] for k in ("NewInternalClient", "NewInternalPort",
                                                  "NewEnabled", "NewPortMappingDescription")}
            self.rows[key]["NewLeaseDuration"] = self.lease
        else:
            assert action == DELETE
            del self.rows[key]
        return 0, {}

    def search(self):
        try:
            while not self.done.is_set():
                try:
                    packet, addr = self.sock.recvfrom(4096)
                except socket.timeout:
                    continue
                self.searches.append(packet)
                assert addr[0] == HOST and packet.startswith(b"M-SEARCH * HTTP/1.1\r\n")
                assert b"InternetGatewayDevice:1\r\n" in packet
                if self.mode == "silent":
                    continue
                for url in ("http://localhost/invalid", self.base + "/igd/device.xml?q=1"):
                    self.sock.sendto(f"HTTP/1.1 200 OK\r\nLoCaTiOn: {url}\r\n\r\n".encode(), addr)
        except Exception as exc:
            self.errors.append(exc)

    def count(self, action, key=None):
        return sum(a == action and (key is None or k == key) for a, k in self.calls)


@contextmanager
def gateway():
    g = Gateway()
    with socket.socket(type=socket.SOCK_DGRAM) as sock, \
            http.server.ThreadingHTTPServer((HOST, 0), Handler) as httpd:
        sock.bind((HOST, 0))
        sock.settimeout(.1)
        g.sock, g.base = sock, f"http://{HOST}:{httpd.server_port}"
        httpd.gateway = g
        httpd.handle_error = lambda conn, addr: g.errors.append(addr)
        threads = [threading.Thread(target=func, daemon=True)
                   for func in (g.search, lambda: httpd.serve_forever(.05))]
        for thread in threads:
            thread.start()
        try:
            with patch.dict(os.environ, ARIA2_NEXT_TEST_SSDP=str(sock.getsockname()[1])):
                yield g
        except BaseException:
            print("UPnP", g.gets, g.calls[-20:], g.rows, g.errors, flush=True)
            raise
        finally:
            g.release.set()
            g.done.set()
            httpd.shutdown()
            for thread in threads:
                thread.join(2)
        assert not g.errors, g.errors


def mappings(call, enabled=True):
    result = call("getUpnpStatus")
    assert result["enabled"] is enabled and "aria2-" not in str(result), result
    entries = {}
    for row in result["mappings"]:
        assert row["internalPort"] == row["externalPort"] and int(row["internalPort"]) != call.port
        key = row["protocol"], int(row["internalPort"])
        assert key not in entries
        entries[key] = row
    return entries


def expect(call, keys, state="mapped"):
    def ready():
        rows = mappings(call)
        return rows if set(rows) == set(keys) and all(r["state"] == state for r in rows.values()) else None

    try:
        return wait(ready, 7)
    except AssertionError:
        print("status", mappings(call), flush=True)
        raise


def seed(folder, call, name="one", data=DATA, native=True):
    (folder / name).write_bytes(data)
    raw, _ = torrent(name, data, URL)
    gid = add(call, raw) if native else add(call, raw, **{"bt-backend": "libtorrent"})
    if native:
        serving(call, gid, len(data))
    else:
        wait(lambda: seeding(call, gid))
        assert call("tellStatus", gid)["btBackend"] == "libtorrent"
    return gid


def defaults(root):
    with gateway() as g:
        for exe in (EXE, ARIA):
            folder = root / exe.stem
            with engine(folder, *LOCAL, exe=exe) as (call, _):
                assert not mappings(call, False)
                assert call("getGlobalOption")[OPTION] == "false"
                call("getUpnpStatus", 1, error=True)
                call("changeGlobalOption", {OPTION: "true"}, error=True)
                call("addUri", [URL], {OPTION: "true"}, error=True)
                gid = seed(folder, call)
                call("changeOption", gid, {OPTION: "true"}, error=True)
                assert not mappings(call, False)
        assert not g.searches


def shared(root):
    folder, port = root / "shared", free_port()
    key = ("TCP", port)
    with gateway() as g:
        g.lease = 40
        with engine(folder, *LOCAL, ON, "--header=X-Download: private", listen=port) as (call, _):
            assert not mappings(call) and not g.searches
            a = seed(folder, call)
            b = seed(folder, call, "two", TAIL)
            row = expect(call, [key])[key]
            assert 0 < int(row["leaseRemaining"]) <= g.lease and not row["error"]
            assert len(g.searches) == 1 and list(g.rows) == [key]
            old = g.rows[key].copy()
            wait(lambda: g.count(ADD) >= 2, 5)
            assert old == g.rows[key] and not g.count(DELETE)
            g.rows.clear()  # The gateway lost its mappings.
            wait(lambda: key in g.rows, 5)
            call("pause", a)
            wait(lambda: status(call, a, "paused"))
            assert key in g.rows and not g.count(DELETE)
            call("remove", b)
            wait(lambda: not g.rows and not mappings(call))
            assert g.count(DELETE) == 1
            call("unpause", a)
            wait(lambda: seeding(call, a))
            expect(call, [key])
        assert not g.rows and g.count(DELETE) == 2


def legacy(root):
    folder, port = root / "legacy", free_port()
    key = ("TCP", port)
    with gateway() as g:
        g.service = SERVICE + "WANPPPConnection:1"
        with engine(folder, ON, "--interface=127.0.0.1", "--disable-ipv6=true",
                    "--check-integrity=true", listen=port) as (call, _):
            gid = seed(folder, call, native=False)
            expect(call, [key])
            assert list(g.rows) == [key]
            call("pause", gid)
            wait(lambda: not g.rows and not mappings(call))
        assert g.count(DELETE) == 1


def configured(root):
    folder = root / "configured"
    folder.mkdir()
    (folder / "aria2.conf").write_text(OPTION + "=true\n")
    with gateway() as g, patch.object(resume, "COMMON", [arg for arg in resume.COMMON
                                                         if arg != "--no-conf"]):
        with engine(folder, *LOCAL, "--conf-path=aria2.conf") as (call, _):
            assert call("getGlobalOption")[OPTION] == "true"
            assert not mappings(call) and not g.searches
            raw, _ = torrent("paused", DATA, URL)
            call("addTorrent", base64.b64encode(raw).decode(), [], {OPTION: "true"}, error=True)
            gid = add(call, raw, pause="true")
            wait(lambda: status(call, gid, "paused"))
            assert not mappings(call) and not g.searches
            (folder / "paused").write_bytes(DATA)
            call("unpause", gid)
            serving(call, gid, len(DATA))
            wait(lambda: g.rows)
        assert not g.rows and g.count(DELETE) == 1


def mixed(root):
    folder = root / "mixed"
    low, high = pair()
    with gateway() as g:
        with engine(folder, *LOCAL, ON, listen=f"{low}-{high}") as (call, _):
            a = seed(folder, call)
            expect(call, [("TCP", high)])
            (folder / "legacy").write_bytes(TAIL)
            raw, _ = torrent("legacy", TAIL, URL)
            b = add(call, raw, **{"bt-backend": "libtorrent"})
            wait(lambda: seeding(call, b))
            assert status(call, b)["btBackend"] == "libtorrent"
            expect(call, [("TCP", low), ("TCP", high)])
            assert len(g.searches) == 1 and g.count(ADD) == 2
            call("remove", a)
            wait(lambda: status(call, a, "removed"))
            expect(call, [("TCP", low)])
            assert g.count(DELETE, ("TCP", high)) == 1 and seeding(call, b)
        assert not g.rows and g.count(DELETE) == 2


def reboot(root):
    folder, port = root / "reboot", free_port()
    key = ("TCP", port)
    with gateway() as g:
        g.lease = 40
        with engine(folder, *LOCAL, ON, listen=port) as (call, _):
            seed(folder, call)
            expect(call, [key])
            g.rows.clear()
            g.path = "new"
            wait(lambda: g.count(ADD) == 2 and key in g.rows, 12)
            expect(call, [key])
            assert len(g.searches) == 2 and len(g.gets) == 2
        assert not g.rows and g.count(DELETE) == 1


def lost_reply(root):
    folder, port = root / "lost", free_port()
    with gateway() as g:
        g.mode = "lost"
        with engine(folder, *LOCAL, ON, listen=port) as (call, _):
            gid = seed(folder, call)
            expect(call, [("TCP", port)], "failed")
            assert seeding(call, gid) and g.count(ADD) == 1
        assert not g.rows and g.count(DELETE) == 1


def handover(root):
    folder, port = root / "handover", free_port()
    key = ("TCP", port)
    with jobs(folder) as create, gateway() as g, engine(folder, *LOCAL, ON, listen=port) as (call, _):
        job = create()
        job.gate.clear()
        try:
            a = job.add(call, **{"seed-time": "0"})
            assert job.started.wait(6)
            expect(call, [key])
            (folder / "legacy").write_bytes(TAIL)
            raw, _ = torrent("legacy", TAIL, URL)
            b = add(call, raw, **{"bt-backend": "libtorrent"})
            wait(lambda: seeding(call, b))
            expect(call, [key])
            call("pause", b)
            wait(lambda: status(call, b, "paused"))
            # The native transfer is still active, but has yielded its optional listener.
            wait(lambda: not mappings(call))
            assert not g.rows and status(call, a)
            call("remove", a)
        finally:
            job.gate.set()


def no_listener(root):
    folder = root / "query"
    with jobs(folder) as create, Node() as node, socket.socket() as busy, gateway() as g:
        busy.bind(("", 0))
        busy.listen()
        job = create()
        job.gate.clear()
        with engine(folder, *settings(node), ON, listen=busy.getsockname()[1]) as (call, _):
            try:
                gid = job.add(call)
                assert job.started.wait(6)
                wait(lambda: node.queries)
                udp = node.queries[0][1]
                expect(call, [("UDP", udp)])
                call("remove", gid)
            finally:
                job.gate.set()
            wait(lambda: not mappings(call))
        assert not node.announces and g.count(ADD) == g.count(DELETE) == 1


def transfer(root):
    folder = root / "transfer"
    with jobs(folder) as create, Node() as node, gateway() as g, \
            socket.socket(type=socket.SOCK_DGRAM) as held, socket.socket() as taken:
        g.service = SERVICE + "WANIPConnection:1"
        public, private = create(), create(private=True)
        private.mode = "tracker"
        node.peers[public.digest] = public.seeds[0].address
        with socket.socket(type=socket.SOCK_DGRAM) as other:
            for sock in (held, other):
                sock.bind(("0.0.0.0", 0))
            busy, available = sorted((held, other), key=lambda s: -s.getsockname()[1])
            udp, occupied = available.getsockname()[1], busy.getsockname()[1]
            available.close()
            tcp, high = pair()
            taken.bind(("", high))
            taken.listen()
            with engine(folder, *settings(node), ON, f"--dht-listen-port={occupied},{udp}",
                        listen=f"{tcp}-{high}") as (call, _):
                gid = public.add(call, **{"seed-time": "1"})
                serving(call, gid, len(public.data))
                assert (folder / public.name).read_bytes() == public.data
                assert (public.digest, udp) in node.queries
                expect(call, [("TCP", tcp), ("UDP", udp)])
                assert g.count(ADD) == 2 and not g.count(DELETE)
                second = private.add(call, **{"seed-time": "1"})
                serving(call, second, len(private.data))
                call("pause", gid)
                wait(lambda: status(call, gid, "paused"))
                expect(call, [("TCP", tcp)])
                assert set(g.rows) == {("TCP", tcp)}
        assert g.count(DELETE) == 2 and not g.rows


def metadata(root):
    folder = root / "metadata"
    magnet = "magnet:?xt=urn:btih:" + "ab" * 20 + "&tr=" + urllib.parse.quote(URL, safe="")
    with gateway() as g, engine(folder, *LOCAL, ON) as (call, _):
        gid = call("addUri", [magnet], {"bt-metadata-only": "true"})
        wait(lambda: status(call, gid))
        wait(lambda: any(r[1] == b"\xab" * 20 for r in TRACKER.history))
        call("remove", gid)
        wait(lambda: status(call, gid, "removed"))
        assert not mappings(call) and not g.searches


def errors(root):
    for mode in ("conflict", "718", "725", "other", "base", "dtd", "redirect", "huge", "bad",
                 "permanent", "changed"):
        folder, port = root / mode, free_port()
        key = ("TCP", port)
        with gateway() as g:
            g.mode = mode
            if mode == "conflict":
                g.rows[key] = {"NewInternalClient": HOST, "NewInternalPort": port,
                               "NewPortMappingDescription": "other", "NewEnabled": 1,
                               "NewLeaseDuration": 60}
            if mode == "permanent":
                g.lease = 0
            with engine(folder, *LOCAL, ON, listen=port) as (call, _):
                gid = seed(folder, call)
                if mode == "changed":
                    expect(call, [key])
                    g.rows[key]["NewPortMappingDescription"] = "other"
                else:
                    row = expect(call, [key], "failed")[key]
                    assert row["error"] and row["leaseRemaining"] == "0", row
                assert seeding(call, gid)
            assert len(g.gets) == 1
            if mode in ("conflict", "changed"):
                assert not g.count(DELETE) and g.rows[key]["NewPortMappingDescription"] == "other"
            if mode not in ("718", "725", "changed", "permanent"):
                assert not g.count(ADD)
            if mode in ("other", "base", "dtd", "redirect", "huge"):
                assert not g.calls
            if mode == "permanent":
                assert not g.rows and g.count(DELETE) == 1


def cancel(root):
    for mode in ("silent", "block"):
        folder = root / mode
        with gateway() as g:
            g.mode = mode
            with engine(folder, *LOCAL, ON) as (call, proc):
                seed(folder, call)
                wait(lambda: g.searches if mode == "silent" else g.calls)
                start = time.monotonic()
                call("shutdown")
                assert proc.wait(6) in (0, 7)
                assert time.monotonic() - start < 5 and not g.count(ADD)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, tracker() as (TRACKER, URL):
        for case in (defaults, configured, shared, legacy, mixed, handover, transfer,
                     no_listener, metadata, errors, reboot, lost_reply, cancel):
            print(case.__name__, flush=True)
            case(Path(tmp))
