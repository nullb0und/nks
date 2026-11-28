"""A real flag-off supervisor must initialize without a usable gateway URL."""

import json
import os
import subprocess
import sys
from pathlib import Path

import httpx2


def test_gateway_disabled_skips_model_proxy_and_credential_push(tmp_path: Path) -> None:
    process = subprocess.Popen(
        [sys.executable, "-m", "supervisor", "--state-dir", str(tmp_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={
            **os.environ,
            "SAW_MODEL_GATEWAY": "0",
            "SAW_MODEL_GATEWAY_URL": "invalid-if-initialized",
        },
    )
    try:
        assert process.stdout is not None
        line = process.stdout.readline()
        assert line.startswith("READY "), "Flag-off supervisor failed to initialize"
        ready = json.loads(line.removeprefix("READY "))
        with httpx2.Client(base_url=f"http://127.0.0.1:{ready['port']}", trust_env=False) as http:
            assert http.get("/health").status_code == 204
            response = http.post(
                "/gateway/credentials",
                headers={"Authorization": "Bearer " + ready["token"]},
                json={"access_token": "fixture-access-token"},
            )
            assert response.status_code in {404, 503}
            assert (
                http.post(
                    "/supervisor/shutdown",
                    headers={"Authorization": "Bearer " + ready["token"]},
                ).status_code
                == 204
            )
        process.wait(timeout=10)
        assert process.returncode == 0
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
