"""Regression coverage for native WebDriver session setup and failure reporting."""

import contextlib
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from native_test import session_capabilities, wait_connected, webdriver_request


def test_connected_production_supervisor_needs_no_legacy_pong():
    wait_connected(lambda: "connected", lambda: None)


def test_startup_failure_reports_the_ui_error_instead_of_timing_out():
    with pytest.raises(AssertionError, match="Supervisor API request failed"):
        wait_connected(lambda: "failed", lambda: "Supervisor API request failed (403)")


@pytest.fixture
def driver_server():
    requests = []
    attempts = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append(payload)
            attempts[self.path] = attempts.get(self.path, 0) + 1
            if self.path == "/disconnect-always" or (
                self.path == "/disconnect-once" and attempts[self.path] == 1
            ):
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                return
            if self.path == "/slow-session":
                time.sleep(0.15)
            body = json.dumps({"value": {"sessionId": "native-session"}}).encode()
            if self.path == "/failed-session":
                body = json.dumps(
                    {
                        "value": {
                            "error": "session not created",
                            "message": "DevTools endpoint was not found",
                        }
                    }
                ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_windows_attaches_without_asking_driver_to_launch_app():
    capabilities = session_capabilities(Path("demo.exe"), "127.0.0.1:9222")
    assert capabilities == {
        "browserName": "webview2",
        "ms:edgeOptions": {"debuggerAddress": "127.0.0.1:9222"},
    }
    assert "tauri:options" not in capabilities
    assert "binary" not in capabilities["ms:edgeOptions"]


def test_linux_keeps_tauri_driver_launch_contract():
    assert session_capabilities(Path("demo")) == {
        "browserName": "wry",
        "tauri:options": {"application": "demo"},
    }


def test_session_can_use_a_longer_timeout_than_commands(driver_server):
    base_url, requests = driver_server
    capabilities = {"capabilities": {"alwaysMatch": session_capabilities("demo")}}
    assert webdriver_request(base_url, "POST", "/slow-session", capabilities, timeout=1) == {
        "sessionId": "native-session",
    }
    assert requests == [capabilities]


def test_timeout_identifies_the_failing_webdriver_operation(driver_server):
    base_url, _ = driver_server
    with pytest.raises(RuntimeError, match=r"WebDriver POST /slow-session.*timeout=0.02s"):
        webdriver_request(base_url, "POST", "/slow-session", {}, timeout=0.02)


def test_driver_session_error_is_preserved(driver_server):
    base_url, _ = driver_server
    with pytest.raises(RuntimeError, match="DevTools endpoint was not found"):
        webdriver_request(base_url, "POST", "/failed-session", {})


def test_ui_state_read_recovers_from_closed_driver_connection(driver_server):
    base_url, requests = driver_server
    payload = {"script": "return document.querySelector('h2').textContent", "args": []}
    assert webdriver_request(base_url, "POST", "/disconnect-once", payload, read_only=True) == {
        "sessionId": "native-session",
    }
    assert requests == [payload, payload]


def test_click_is_not_replayed_when_its_reply_is_lost(driver_server):
    base_url, requests = driver_server
    payload = {"script": "document.querySelector('button').click()", "args": []}
    with pytest.raises(RuntimeError, match="disconnected"):
        webdriver_request(base_url, "POST", "/disconnect-once", payload)
    assert requests == [payload]


def test_persistent_disconnect_still_fails_after_two_read_retries(driver_server):
    base_url, requests = driver_server
    with pytest.raises(RuntimeError, match="disconnected"):
        webdriver_request(base_url, "POST", "/disconnect-always", {}, read_only=True)
    assert len(requests) == 3


def test_webdriver_error_is_not_retried_even_for_a_read(driver_server):
    base_url, requests = driver_server
    with pytest.raises(RuntimeError, match="DevTools endpoint was not found"):
        webdriver_request(base_url, "POST", "/failed-session", {}, read_only=True)
    assert len(requests) == 1
