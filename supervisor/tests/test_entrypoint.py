"""Exercise the real loopback server, bootstrap protocol and runtime socket."""

import json
import subprocess
import sys
import time
from pathlib import Path

import httpx2
import pytest
from websockets.exceptions import ConnectionClosedOK
from websockets.sync.client import connect


def test_real_process_lifecycle(tmp_path: Path) -> None:
    creation_flags = 0
    if sys.platform == "win32":
        creation_flags = subprocess.CREATE_NO_WINDOW
    output = tmp_path / "stdout.txt"
    errors = tmp_path / "stderr.txt"
    with output.open("w", encoding="utf-8") as stdout, errors.open("w", encoding="utf-8") as stderr:
        process = subprocess.Popen(
            [sys.executable, "-m", "supervisor"],
            cwd=tmp_path,
            stdout=stdout,
            stderr=stderr,
            creationflags=creation_flags,
        )
        try:
            deadline = time.monotonic() + 20
            while True:
                line = output.read_text(encoding="utf-8").strip()
                if line.startswith("READY "):
                    ready = json.loads(line.removeprefix("READY "))
                    break
                if process.poll() is not None:
                    pytest.fail("Supervisor exited before READY: " + errors.read_text())
                if time.monotonic() >= deadline:
                    pytest.fail("Supervisor did not become ready in 20 seconds")
                time.sleep(0.02)
            assert len(ready["token"]) == 43
            assert 0 < ready["port"] <= 65535
            base_url = f"http://127.0.0.1:{ready['port']}"
            headers = {"Authorization": f"Bearer {ready['token']}"}
            with httpx2.Client(
                base_url=base_url, headers=headers, trust_env=False, timeout=5
            ) as api:
                assert api.get("/health").status_code == 204
                assert api.get("/sessions", headers={"Authorization": ""}).status_code == 401
                created = api.post("/sessions")
                assert created.status_code == 201
                session = created.json()
                path = f"/sessions/{session['id']}"
                assert api.post(path + "/start").json()["state"] == "running"
                assert api.post("/sessions").status_code == 409
                with connect(
                    f"ws://127.0.0.1:{session['runtime_port']}{path}/ws",
                    additional_headers={"Authorization": f"Bearer {session['runtime_token']}"},
                    proxy=None,
                    open_timeout=5,
                ) as ws:
                    ws.send(
                        json.dumps(
                            {
                                "schema_version": 1,
                                "id": "smoke-request",
                                "ts": session["created_at"],
                                "session": session["id"],
                                "type": "exec.request",
                                "payload": {"command": "pwd", "cwd": "/workspace"},
                            }
                        )
                    )
                    assert json.loads(ws.recv(timeout=5))["payload"] == {
                        "id": "smoke-request",
                        "allow": False,
                    }
                    assert api.post(path + "/pause").json()["state"] == "paused"
                    assert api.post(path + "/resume").json()["state"] == "running"
                    assert api.post(path + "/stop").json()["state"] == "stopped"
                    with pytest.raises(ConnectionClosedOK):
                        ws.recv(timeout=5)
                assert api.post("/sessions").status_code == 201
            assert len(output.read_text(encoding="utf-8").splitlines()) == 1
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
