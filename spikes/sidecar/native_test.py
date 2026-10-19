"""Native WebDriver smoke test, driven through tauri-driver on Windows/Linux.

Run under xvfb-run on Linux. Only operates on the supplied demo executable.
"""

import argparse
import base64
import contextlib
import http.client
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import psutil


def session_capabilities(application, debugger_address=None):
    if debugger_address is not None:
        # Microsoft supports attaching to an existing WebView2. Letting
        # EdgeDriver launch the app can hang on Windows CI (runner-images#14738).
        return {
            "browserName": "webview2",
            "ms:edgeOptions": {"debuggerAddress": debugger_address},
        }
    return {"browserName": "wry", "tauri:options": {"application": str(application)}}


def webdriver_request(base_url, method, path, payload=None, timeout=15, *, read_only=False):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    # WebKit may close a pooled HTTP connection while tauri-driver is forwarding
    # a request. Only replay reads: a lost reply to a click/session command does
    # not establish whether that action already ran.
    safe_to_replay = read_only or method == "GET"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                value = json.load(response)["value"]
        except (
            http.client.RemoteDisconnected,
            ConnectionResetError,
            ConnectionAbortedError,
        ) as error:
            if not safe_to_replay or attempt == 2:
                raise RuntimeError(f"WebDriver {method} {path} disconnected: {error}") from error
            print(
                f"WebDriver read disconnected; retry {attempt + 1}/2: {method} {path}", flush=True
            )
            time.sleep(0.2)
            continue
        except urllib.error.HTTPError as error:
            raise RuntimeError(error.read().decode()) from error
        except (TimeoutError, urllib.error.URLError) as error:
            raise RuntimeError(
                f"WebDriver {method} {path} failed (timeout={timeout}s): {error}"
            ) from error
        if isinstance(value, dict) and "error" in value:
            raise RuntimeError(value)
        return value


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
    parser.add_argument("--session-timeout", type=float, default=120)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.session_timeout <= 0:
        parser.error("--session-timeout must be positive")
    application = args.application.resolve()
    if not application.is_file():
        parser.error(f"Application does not exist: {application}")
    # WSL localhost forwarding can expose Linux ports to Windows. Each native
    # test run needs its own driver/native-driver ports on this shared machine.
    with socket.socket() as first, socket.socket() as second:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        port, native_port = first.getsockname()[1], second.getsockname()[1]
    windows = sys.platform == "win32"
    if windows:
        native_driver = args.native_driver or shutil.which("msedgedriver")
        if not native_driver or not Path(native_driver).is_file():
            parser.error("Windows requires --native-driver pointing to msedgedriver.exe")
        command = [
            native_driver,
            f"--port={port}",
            f"--log-path={args.output.resolve().with_suffix('.driver.log')}",
        ]
    else:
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
    stage = "driver startup"
    profiles = tempfile.TemporaryDirectory(prefix="sa6-webview-", ignore_cleanup_errors=True)
    session_count = 0
    base_url = f"http://127.0.0.1:{port}"

    def request(method, path, payload=None, timeout=15, *, read_only=False):
        return webdriver_request(
            base_url, method, path, payload, timeout=timeout, read_only=read_only
        )

    def progress(value):
        nonlocal stage
        stage = value
        print(f"Native test: {stage}", flush=True)

    def script(code, *, read_only=False):
        return request(
            "POST",
            f"/session/{session}/execute/sync",
            {"script": code, "args": []},
            read_only=read_only,
        )

    def text(name):
        return script(
            f"return document.querySelector('[data-testid=\"{name}\"]')?.textContent",
            read_only=True,
        )

    def click(name):
        script(f"document.querySelector('[data-testid=\"{name}\"]').click()")

    def sidecar_tree():
        process = psutil.Process(int(text("pid")))
        tree = [process, *process.children(recursive=True)]
        tracked.extend(tree)
        return tree

    def start_session():
        nonlocal session, session_count
        progress("create native WebDriver session")
        debugger_address = None
        if windows:
            session_count += 1
            with socket.socket() as debug_socket:
                debug_socket.bind(("127.0.0.1", 0))
                debug_port = debug_socket.getsockname()[1]
            debugger_address = f"127.0.0.1:{debug_port}"
            environment = os.environ.copy()
            environment["TAURI_WEBVIEW_AUTOMATION"] = "true"
            environment["WEBVIEW2_USER_DATA_FOLDER"] = str(Path(profiles.name) / str(session_count))
            environment["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = (
                f"--remote-debugging-port={debug_port} --remote-debugging-address=127.0.0.1"
            )
            launched = subprocess.Popen(
                [str(application)], env=environment, creationflags=flags, stdout=log, stderr=log
            )
            tracked.append(psutil.Process(launched.pid))

            def webview_ready():
                if launched.poll() is not None:
                    raise RuntimeError(f"App exited before WebView2 startup: {launched.returncode}")
                try:
                    with urllib.request.urlopen(
                        f"http://{debugger_address}/json/version",
                        timeout=1,
                    ) as response:
                        return json.load(response).get("webSocketDebuggerUrl")
                except (OSError, ValueError):
                    return False

            wait_for(webview_ready, timeout=args.session_timeout)
            # Capture all owned descendants so failed session creation and
            # renderer/host crashes cannot leave browser workers behind.
            tracked.extend(psutil.Process(launched.pid).children(recursive=True))
        value = request(
            "POST",
            "/session",
            {"capabilities": {"alwaysMatch": session_capabilities(application, debugger_address)}},
            timeout=args.session_timeout,
        )
        session = value["sessionId"]
        progress("wait for authenticated supervisor connection and pong")
        wait_for(lambda: text("phase") == "connected", timeout=40)
        wait_for(lambda: int(text("pongs") or 0) > 0)

    try:

        def driver_ready():
            if driver.poll() is not None:
                raise RuntimeError(f"WebDriver exited during startup: {driver.returncode}")
            try:
                return request("GET", "/status", timeout=2).get("ready", False)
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
        progress("kill renderer and verify heartbeat expiry")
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
        progress("repeated Start and second application launch")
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
        progress("explicit Stop")
        click("stop")
        wait_for(lambda: text("phase") == "stopped")
        wait_for(lambda: gone(tree), timeout=5)
        checks.append("explicit Stop reaps launcher and worker")
        click("start")
        wait_for(lambda: text("phase") == "connected")
        tree = sidecar_tree()
        progress("paused heartbeat expiry")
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
        progress("native window close")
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
        progress("abrupt host death")
        # Abrupt host death bypasses the UI close handler and plugin Exit event.
        app_process.kill()
        started = time.monotonic()
        wait_for(lambda: gone(tree), timeout=14)
        crash_exit_s = round(time.monotonic() - started, 2)
        checks.append("abrupt app crash leaves no sidecar after deadline")
        report = {
            "measured_at": datetime.now(UTC).isoformat(),
            "platform": platform.platform(),
            "status": "passed",
            "driver_mode": "webview2-attach" if windows else "tauri-driver",
            "checks": checks,
            "ui_spawn_to_ready_ms": ui_ready_ms,
            "app_tree_rss_bytes": app_rss,
            "heartbeat_exit_seconds": heartbeat_exit_s,
            "renderer_crash_exit_seconds": renderer_exit_s,
            "abrupt_app_exit_seconds": crash_exit_s,
        }
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
    except Exception as error:
        failure = {
            "status": "failed",
            "stage": stage,
            "error": str(error),
            "checks": checks,
            "driver_exit_code": driver.poll(),
        }
        args.output.write_text(json.dumps(failure, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(failure, indent=2), flush=True)
        log.flush()
        for diagnostic in (args.output.with_suffix(".log"), args.output.with_suffix(".driver.log")):
            if diagnostic.is_file():
                print(
                    f"--- {diagnostic.name} ---\n"
                    + diagnostic.read_text(encoding="utf-8", errors="replace")[-8000:],
                    flush=True,
                )
        raise
    finally:
        if session:
            with contextlib.suppress(Exception):
                request("DELETE", f"/session/{session}", timeout=5)
        for process in reversed(tracked):
            with contextlib.suppress(psutil.NoSuchProcess):
                process.kill()
        with contextlib.suppress(psutil.NoSuchProcess):
            for process in psutil.Process(driver.pid).children(recursive=True):
                with contextlib.suppress(psutil.NoSuchProcess):
                    process.kill()
        driver.kill()
        driver.wait(timeout=5)
        log.close()
        profiles.cleanup()


if __name__ == "__main__":
    main()
