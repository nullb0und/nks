"""Run against source or SIDECAR_EXECUTABLE; exercise real OS processes and sockets."""

import asyncio
import contextlib
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil
import pytest
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

HERE = Path(__file__).resolve().parent


class Supervisor:
    def __init__(self):
        binary = os.environ.get("SIDECAR_EXECUTABLE")
        command = (
            [str(Path(binary).resolve())] if binary else [sys.executable, str(HERE / "stub.py")]
        )
        self.started = time.perf_counter()
        self.process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=(subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0),
        )
        self.descendants = []
        lines = queue.Queue()
        threading.Thread(
            target=lambda: lines.put(self.process.stdout.readline()), daemon=True
        ).start()
        try:
            line = lines.get(timeout=30)
            self.ready_ms = (time.perf_counter() - self.started) * 1000
            if not line.startswith("READY "):
                raise RuntimeError("Missing READY (see supervisor stderr)")
            info = json.loads(line[6:])
            assert isinstance(info["port"], int) and 0 < info["port"] <= 65535
            assert len(info["token"]) == 43
            self.port, self.token = info["port"], info["token"]
            parent = psutil.Process(self.process.pid)
            self.descendants = parent.children(recursive=True)
            self.rss_bytes = sum(p.memory_info().rss for p in [parent, *self.descendants])
        except BaseException:
            self.cleanup()
            raise

    def connect(self, origin="http://tauri.localhost"):
        return connect(f"ws://127.0.0.1:{self.port}/ws", origin=origin, open_timeout=3)

    async def send(self, ws, kind, **extra):
        await ws.send(json.dumps({"type": kind, "token": self.token, **extra}))

    async def auth(self, ws):
        await self.send(ws, "auth")
        assert json.loads(await ws.recv()) == {"type": "authenticated"}

    async def stop(self):
        async with self.connect() as ws:
            await self.auth(ws)
            await self.send(ws, "shutdown")
            assert json.loads(await ws.recv())["type"] == "stopping"
        await asyncio.to_thread(self.process.wait, 5)
        self.assert_exited()

    def assert_exited(self):
        assert self.process.returncode == 0
        for child in self.descendants:
            # Windows can report is_running() briefly while the worker exits.
            with contextlib.suppress(psutil.NoSuchProcess):
                child.wait(timeout=2)
        assert self.process.stdout.read() == ""  # exactly one stdout line

    def cleanup(self):
        if self.process.poll() is None:
            with contextlib.suppress(psutil.NoSuchProcess):
                self.descendants = psutil.Process(self.process.pid).children(recursive=True)
            for child in reversed(self.descendants):
                with contextlib.suppress(psutil.NoSuchProcess):
                    child.kill()
            self.process.kill()
            self.process.wait(timeout=5)
        self.process.stdout.close()
        self.process.stderr.close()


@pytest.fixture
def supervisor():
    instance = Supervisor()
    try:
        yield instance
    finally:
        instance.cleanup()


def test_auth_ping_shutdown(supervisor):
    async def scenario():
        async with supervisor.connect() as ws:
            await supervisor.auth(ws)
            await supervisor.send(ws, "heartbeat")
            assert json.loads(await ws.recv())["type"] == "heartbeat"
            await supervisor.send(ws, "ping", id="roundtrip")
            assert json.loads(await ws.recv()) == {"type": "pong", "id": "roundtrip"}
        await supervisor.stop()

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "payload",
    [
        {"type": "auth", "token": "wrong"},
        ["not-an-envelope"],
        {"type": "heartbeat", "token": "wrong"},
    ],
)
def test_invalid_auth(supervisor, payload):
    async def scenario():
        async with supervisor.connect() as ws:
            await ws.send(json.dumps(payload))
            with pytest.raises(ConnectionClosed) as error:
                await ws.recv()
            assert error.value.rcvd.code == 1008
        await supervisor.stop()

    asyncio.run(scenario())


def test_browser_origin_denied(supervisor):
    async def scenario():
        with pytest.raises(InvalidStatus):
            async with supervisor.connect(origin="https://example.com"):
                pytest.fail("Untrusted browser origin accepted")
        await supervisor.stop()

    asyncio.run(scenario())


def test_token_required_on_every_message(supervisor):
    async def scenario():
        async with supervisor.connect() as ws:
            await supervisor.auth(ws)
            await ws.send(json.dumps({"type": "shutdown"}))
            with pytest.raises(ConnectionClosed):
                await ws.recv()
        assert supervisor.process.poll() is None
        await supervisor.stop()

    asyncio.run(scenario())


@pytest.mark.parametrize("idle_socket", [False, True])
def test_watchdog_without_heartbeat(supervisor, idle_socket):
    async def scenario():
        if idle_socket:
            async with supervisor.connect() as ws:
                await supervisor.auth(ws)
                await asyncio.to_thread(supervisor.process.wait, 13)
        else:
            await asyncio.to_thread(supervisor.process.wait, 13)
        elapsed = time.perf_counter() - supervisor.started - supervisor.ready_ms / 1000
        assert 9 <= elapsed <= 13
        supervisor.assert_exited()

    asyncio.run(scenario())


def test_heartbeat_keeps_process_alive_then_expires(supervisor):
    async def scenario():
        async with supervisor.connect() as ws:
            await supervisor.auth(ws)
            for _ in range(6):
                await supervisor.send(ws, "heartbeat")
                assert json.loads(await ws.recv())["type"] == "heartbeat"
                await asyncio.sleep(2)
            assert supervisor.process.poll() is None
        # A renderer crash/disconnect must not refresh the lease.
        await asyncio.to_thread(supervisor.process.wait, 13)
        supervisor.assert_exited()

    asyncio.run(scenario())


def test_concurrent_processes_have_distinct_ports_and_tokens(supervisor):
    second = Supervisor()
    try:
        assert second.port != supervisor.port
        assert second.token != supervisor.token
        asyncio.run(second.stop())
        asyncio.run(supervisor.stop())
    finally:
        second.cleanup()
