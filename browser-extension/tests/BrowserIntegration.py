"""Opt-in local Chromium integration test. Run with paths to aria2-next and a Chromium binary.

Only the disposable test profile grants loopback and downloads without a toolbar click.
This exercises the real popup, injected isolated-world script, service worker, browser
downloads API, WebUI, RPC and file writer. No existing browser profile is opened.
"""

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import build_opener, ProxyHandler

import websocket

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from ReplaceUriTest import client, completed, partial, site, until, WAITING, RELEASE

opener = build_opener(ProxyHandler({}))


class Page:
    def __init__(self, endpoint):
        self.ws = websocket.create_connection(endpoint, suppress_origin=True, timeout=8)
        self.serial = 0

    def call(self, method, **params):
        self.serial += 1
        self.ws.send(json.dumps(dict(id=self.serial, method=method, params=params)))
        while True:
            data = json.loads(self.ws.recv())
            if data.get("id") == self.serial:
                assert "error" not in data, data
                return data.get("result")

    def js(self, expression):
        result = self.call(
            "Runtime.evaluate",
            expression=expression,
            returnByValue=True,
            awaitPromise=True,
            userGesture=True,
        )
        assert not result.get("exceptionDetails"), result
        return result["result"].get("value")

    def wait(self, condition):
        try:
            until(lambda: self.js(condition))
        except AssertionError:
            print("Page text", self.js("document.body?.innerText?.slice(0, 1400)"))
            raise

    def screenshot(self, name, selector):
        if not args.screenshots:
            return
        rect = self.js(
            "(() => { const r = document.querySelector("
            + json.dumps(selector)
            + ").getBoundingClientRect(); return {x:r.x,y:r.y,width:r.width,height:r.height,scale:1} })()"
        )
        raw = self.call(
            "Page.captureScreenshot", format="png", clip=rect, captureBeyondViewport=True
        )
        (args.screenshots / (name + ".png")).write_bytes(base64.b64decode(raw["data"]))

    def click(self, title):
        query = (
            "Array.from(document.querySelectorAll('button:not(:disabled)')).find("
            "b=>b.offsetWidth && b.innerText.trim().startsWith(" + json.dumps(title) + "))"
        )
        self.wait("!!" + query)
        self.js(query + ".click()")


def exercise(browser, rpc, base, root, gid):
    def targets():
        with opener.open(base + "/json/list", timeout=4) as response:
            return json.load(response)

    def tab(url):
        result = browser.call("Target.createTarget", url=url)
        target = next(e for e in targets() if e["id"] == result["targetId"])
        return Page(target["webSocketDebuggerUrl"])

    ui = tab("about:blank")
    ui.call("Page.enable")
    ui.call(
        "Emulation.setDeviceMetricsOverride",
        width=1440,
        height=985,
        deviceScaleFactor=1,
        mobile=False,
    )
    ui.call(
        "Page.addScriptToEvaluateOnNewDocument",
        source="localStorage.setItem('aria2_next_rpc_token','test')",
    )
    ui.call("Page.navigate", url=f"http://127.0.0.1:{rpc.port}/ui/")
    ui.wait("location.pathname==='/ui/' && !!document.querySelector('.nav-item')")
    if not ui.js("localStorage.getItem('aria2_next_rpc_token')==='test'"):
        ui.js("localStorage.setItem('aria2_next_rpc_token','test')")
        ui.call("Page.reload")
    ui.wait(
        "Array.from(document.querySelectorAll('.nav-item')).some(b => b.innerText.includes('已暂停') && b.innerText.includes('1'))"
    )
    ui.click("已暂停")
    ui.click("更新下载链接")
    ui.wait("!!document.querySelector('dialog[open] #replacement-links')")
    old = rpc("getUris", gid)

    def fill(path):
        ui.js(
            "(() => { const el = document.querySelector('#replacement-links');"
            " el.focus(); el.value="
            + json.dumps(origin + path)
            + "; el.dispatchEvent(new Event('input')); el.blur() })()"
        )
        ui.click("验证链接")

    # Leave the control socket connected and make the separate checker
    # unavailable. Neither its error nor a retry may mutate the original URI.
    ui.js("localStorage.setItem('aria2_next_rpc_endpoint','ws://127.0.0.1:1/jsonrpc')")
    fill("/replacement?sig=offline")
    ui.wait("!!document.querySelector('dialog [role=alert]')")
    ui.js("localStorage.removeItem('aria2_next_rpc_endpoint')")
    assert rpc("getUris", gid) == old
    fill("/wrong?sig=redacted")
    ui.wait("!!document.querySelector('dialog [role=alert]')")
    assert not ui.js("document.querySelector('#replacement-links').value.includes('redacted')")
    assert rpc("getUris", gid) == old
    WAITING.clear()
    RELEASE.clear()
    try:
        fill("/blocked")
        assert WAITING.wait(5)
        ui.click("取消验证")
        ui.wait("!document.body.innerText.includes('正在验证')")
    finally:
        RELEASE.set()
    fill("/replacement?sig=one")
    ui.click("仅更新链接")
    until(lambda: rpc("getUris", gid)[0]["uri"].endswith("sig=one"))
    assert rpc("tellStatus", gid, ["status"])["status"] == "paused"
    ui.wait("!document.querySelector('dialog[open]')")
    ui.click("更新下载链接")
    ui.click("从浏览器捕获")
    print("Embedded UI: rejection, masking, cancellation and update-only passed", flush=True)

    workers = [
        e
        for e in targets()
        if e["url"].startswith("chrome-extension://")
        and e["url"].endswith("/aria2-refresh-test.js")
    ]
    assert len(workers) == 1, [(e["type"], e["url"][:90]) for e in targets()]
    popup = tab(workers[0]["url"].replace("/aria2-refresh-test.js", "/popup.html"))
    popup.wait("!!document.querySelector('#bind')")
    ui.call("Page.bringToFront")
    popup.click("绑定当前暂停任务")
    ui.wait("document.body.innerText.includes('已绑定')")
    # Do not accept a stale offer from a different GID.
    ui.js(
        "(() => { const b=document.querySelector('[data-aria2-capture]').dataset;"
        " window.postMessage({channel:'aria2-next-refresh',type:'offer',gid:'0000000000000000',"
        " nonce:b.aria2Capture,url:'http://127.0.0.1:1/stale'},location.origin) })()"
    )
    time.sleep(0.12)
    assert ui.js("!!document.querySelector('[data-aria2-capture]')")
    popup.click("允许捕获本次浏览器下载")
    popup.wait("document.querySelector('#enable').hidden")
    download = tab("about:blank")
    for route in ("/redirect", "/redirect307"):
        download.js("location.href=" + json.dumps(origin + route))
        time.sleep(0.4)
    popup.call("Page.bringToFront")
    popup.call("Page.reload")
    popup.wait("document.querySelectorAll('article').length===2")
    assert not popup.js("document.body.innerText.includes('temp=1')")
    popup.screenshot("extension", "body")
    popup.click("将链接送到 WebUI 验证")
    ui.call("Page.bringToFront")
    ui.wait("document.body.innerText.includes('更新并继续下载')")
    assert rpc("getUris", gid)[0]["uri"].endswith("sig=one")
    ui.screenshot("replacement", "dialog[open]")
    ui.click("更新并继续下载")
    completed(rpc, gid, root / "test.bin")
    assert rpc("getUris", gid)[0]["uri"].endswith("/replacement?temp=1")
    print(
        "MV3: binding, two downloads, redirects, manual selection, confirmation and SHA-256 passed"
    )


def run(args, root):
    extension = root / "extension"
    shutil.copytree(ROOT / "browser-extension", extension, ignore=shutil.ignore_patterns("tests"))
    manifest = extension / "manifest.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    # Distinguish this worker from Edge's built-in background.js targets.
    shutil.copyfile(extension / "background.js", extension / "aria2-refresh-test.js")
    data["background"]["service_worker"] = "aria2-refresh-test.js"
    data["host_permissions"] = ["http://127.0.0.1/*"]
    data["permissions"].extend(data.pop("optional_permissions"))
    manifest.write_text(json.dumps(data), encoding="utf-8")
    profile = root / "profile"
    downloads = root / "downloads"
    downloads.mkdir()
    with client(args.exe.resolve(), root, "--enable-webui=true") as rpc:
        gid = partial(rpc, origin)
        process = subprocess.Popen(
            [
                str(args.browser),
                "--headless=new",
                "--remote-debugging-port=0",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-sync",
                "--disable-background-networking",
                "--disable-component-update",
                "--user-data-dir=" + str(profile),
                "--disable-extensions-except=" + str(extension),
                "--load-extension=" + str(extension),
                "about:blank",
            ],
            cwd=root,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        browser = None
        try:
            portfile = profile / "DevToolsActivePort"
            until(lambda: portfile.exists() and portfile.stat().st_size > 10)
            port, path = portfile.read_text().splitlines()
            browser = Page("ws://127.0.0.1:" + port + path)
            browser.call(
                "Browser.setDownloadBehavior", behavior="allow", downloadPath=str(downloads)
            )
            exercise(browser, rpc, "http://127.0.0.1:" + port, root, gid)
        finally:
            if browser:
                try:
                    browser.call("Browser.close")
                except websocket.WebSocketException:
                    pass
            if process.poll() is None:
                try:
                    process.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    process.wait()
            # Chromium children can briefly hold the disposable profile's lock files.
            time.sleep(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    parser.add_argument("browser", type=Path)
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    if args.screenshots:
        args.screenshots.mkdir(exist_ok=True, parents=True)
    os.environ["NO_PROXY"] = "127.0.0.1"
    with site() as origin, tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        run(args, Path(folder))
