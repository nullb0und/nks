"""Native WebDriver smoke test, driven through tauri-driver on Windows/Linux.

Run under xvfb-run on Linux. Only operates on the supplied demo executable.
"""

import argparse
import base64
import contextlib
import json
import platform
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import psutil


def wait_for(check, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.2)
    raise AssertionError("Condition did not become true within timeout")


def gone(processes):
    for process in processes:
        with contextlib.suppress(psutil.NoSuchProcess):
            if process.is_running() and process.status() != psutil.STATUS_ZOMBIE:
                return False
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--application", type=Path, required=True)
    parser.add_argument("--driver", default="tauri-driver")
    parser.add_argument("--native-driver")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    application = args.application.resolve()
    # WSL localhost forwarding can expose Linux ports to Windows. Each native
    # test run needs its own driver/native-driver ports on this shared machine.
    with socket.socket() as first, socket.socket() as second:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        port, native_port = first.getsockname()[1], second.getsockname()[1]
    command = [args.driver, "--port", str(port), "--native-port", str(native_port)]
    if args.native_driver:
        command += ["--native-driver", args.native_driver]
    flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    log = args.output.with_suffix(".log").open("w", encoding="utf-8")
    driver = subprocess.Popen(command, stdout=log, stderr=log, creationflags=flags)
    session = None
    tracked = []
    checks = []

    def request(method, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            data=data,
            method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=40) as response:
                value = json.load(response)["value"]
        except urllib.error.HTTPError as error:
            raise RuntimeError(error.read().decode()) from error
        if isinstance(value, dict) and "error" in value:
            raise RuntimeError(value)
        return value

    def script(code):
        return request("POST", f"/session/{session}/execute/sync", {"script": code, "args": []})

    def text(name):
        return script(f"return document.querySelector('[data-testid=\"{name}\"]')?.textContent")

    def click(name):
        script(f"document.querySelector('[data-testid=\"{name}\"]').click()")

    def sidecar_tree():
        process = psutil.Process(int(text("pid")))
        tree = [process, *process.children(recursive=True)]
        tracked.extend(tree)
        return tree

    def start_session():
        nonlocal session
        value = request(
            "POST",
            "/session",
            {
                "capabilities": {
                    "alwaysMatch": {
                        "browserName": "wry",
                        "tauri:options": {"application": str(application)},
                    }
                }
            },
        )
        session = value["sessionId"]
        wait_for(lambda: text("phase") == "connected", timeout=40)
        wait_for(lambda: int(text("pongs") or 0) > 0)

    try:

        def driver_ready():
            try:
                return request("GET", "/status")
            except (OSError, RuntimeError):
                return False

        wait_for(driver_ready)
        start_session()
        checks.append("native shell spawn + READY + authenticated WebSocket + automatic pong")
        initial_pid = text("pid")
        tree = sidecar_tree()
        app_process = next(
            p
            for p in psutil.process_iter(["exe"])
            if p.info["exe"] and Path(p.info["exe"]).resolve() == application
        )
        tracked.append(app_process)
        renderers = []
        for child in app_process.children(recursive=True):
            with contextlib.suppress(psutil.NoSuchProcess):
                if "--type=renderer" in child.cmdline() or child.name() == "WebKitWebProcess":
                    renderers.append(child)
        assert renderers, "No native webview renderer found"
        for renderer in renderers:
            renderer.kill()
        started = time.monotonic()
        wait_for(lambda: gone(tree), timeout=14)
        renderer_exit_s = round(time.monotonic() - started, 2)
        checks.append("real webview renderer crash expires sidecar heartbeat lease")
        app_process.kill()
        with contextlib.suppress(Exception):
            request("DELETE", f"/session/{session}")
        session = None
        start_session()
        tree = sidecar_tree()
        app_process = next(
            p
            for p in psutil.process_iter(["exe"])
            if p.info["exe"] and Path(p.info["exe"]).resolve() == application
        )
        tracked.append(app_process)
        app_tree = [app_process, *app_process.children(recursive=True)]
        initial_pid = text("pid")
        app_rss = sum(p.memory_info().rss for p in app_tree)
        ui_ready_ms = float(text("ready-ms").split()[0])
        for _ in range(4):
            click("start")
        time.sleep(1)
        assert text("pid") == initial_pid
        checks.append("repeated Start keeps same process")
        second = subprocess.Popen(
            [str(application)],
            creationflags=flags,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        second.wait(timeout=10)
        assert text("pid") == initial_pid
        same_apps = [
            p
            for p in psutil.process_iter(["exe"])
            if p.info["exe"] and Path(p.info["exe"]).resolve() == application
        ]
        assert len(same_apps) == 1
        expected_supervisors = {p.pid for p in tree if p.name().startswith("supervisor")}
        assert {
            p.pid for p in app_process.children(recursive=True) if p.name().startswith("supervisor")
        } == expected_supervisors
        checks.append("second app exits; no extra supervisor")
        before = int(text("pongs"))
        click("ping")
        wait_for(lambda: int(text("pongs")) > before)
        screenshot = request("GET", f"/session/{session}/screenshot")
        args.output.with_suffix(".png").write_bytes(base64.b64decode(screenshot))
        click("stop")
        wait_for(lambda: text("phase") == "stopped")
        wait_for(lambda: gone(tree), timeout=5)
        checks.append("explicit Stop reaps launcher and worker")
        click("start")
        wait_for(lambda: text("phase") == "connected")
        tree = sidecar_tree()
        click("crash")
        started = time.monotonic()
        wait_for(lambda: gone(tree), timeout=14)
        heartbeat_exit_s = round(time.monotonic() - started, 2)
        assert 7 <= heartbeat_exit_s <= 13
        checks.append("paused renderer heartbeat reaps entire sidecar within 10s + shutdown grace")
        wait_for(lambda: text("phase") == "stopped")
        click("start")
        wait_for(lambda: text("phase") == "connected")
        tree = sidecar_tree()
        # Exercise the real Tauri close event and the UI's async shutdown handler.
        script(
            "window.__TAURI_INTERNALS__.invoke('plugin:window|close', {label: 'main'}); return true"
        )
        wait_for(lambda: gone([app_process, *tree]), timeout=8)
        checks.append("window close reaps app and complete sidecar tree")
        with contextlib.suppress(Exception):
            request("DELETE", f"/session/{session}")
        session = None
        start_session()
        tree = sidecar_tree()
        app_process = next(
            p
            for p in psutil.process_iter(["exe"])
            if p.info["exe"] and Path(p.info["exe"]).resolve() == application
        )
        tracked.append(app_process)
        # Abrupt host death bypasses the UI close handler and plugin Exit event.
        app_process.kill()
        started = time.monotonic()
        wait_for(lambda: gone(tree), timeout=14)
        crash_exit_s = round(time.monotonic() - started, 2)
        checks.append("abrupt app crash leaves no sidecar after deadline")
        report = {
            "measured_at": datetime.now(UTC).isoformat(),
            "platform": platform.platform(),
            "checks": checks,
            "ui_spawn_to_ready_ms": ui_ready_ms,
            "app_tree_rss_bytes": app_rss,
            "heartbeat_exit_seconds": heartbeat_exit_s,
            "renderer_crash_exit_seconds": renderer_exit_s,
            "abrupt_app_exit_seconds": crash_exit_s,
        }
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
    finally:
        if session:
            with contextlib.suppress(Exception):
                request("DELETE", f"/session/{session}")
        for process in reversed(tracked):
            with contextlib.suppress(psutil.NoSuchProcess):
                process.kill()
        for process in psutil.Process(driver.pid).children(recursive=True):
            with contextlib.suppress(psutil.NoSuchProcess):
                process.kill()
        driver.kill()
        driver.wait(timeout=5)
        log.close()


if __name__ == "__main__":
    main()
