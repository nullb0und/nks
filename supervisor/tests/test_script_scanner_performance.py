"""Adversarial scanner timing checks and long-line fail-closed behavior."""

import asyncio
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from supervisor.policy import PolicySet, PolicySnapshot
from supervisor.request_handler import RequestHandler

_SCRIPT_LIMIT = 256 * 1024
_CHILD_TIMEOUT = 2.0


def _near_limit(fragment: str) -> str:
    repeats = (_SCRIPT_LIMIT - 1) // len(fragment)
    return fragment * repeats + "x" * (_SCRIPT_LIMIT - len(fragment) * repeats)


def _adversarial_inputs() -> list[tuple[str, str]]:
    return [
        ("download", _near_limit("curl ")),
        ("decode", _near_limit("base64 ")),
        ("etc redirect", _near_limit("> ")),
        ("etc command", _near_limit("cp ")),
        ("etc sed", _near_limit("sed ")),
        ("etc python write", _near_limit("open('")),
        ("secret path", _near_limit("id_rsa/")),
        ("delimiters", _near_limit("|;\"'/")),
    ]


def _measure_scan(script: str) -> float | None:
    project_root = Path(__file__).resolve().parents[2]
    child = (
        "import sys, time; from supervisor.script_scanner import scan_script; "
        "text = sys.stdin.read(); start = time.perf_counter(); scan_script(text); "
        "print(time.perf_counter() - start)"
    )
    try:
        result = subprocess.run(
            [sys.executable, "-c", child],
            input=script,
            text=True,
            capture_output=True,
            cwd=project_root,
            timeout=_CHILD_TIMEOUT,
            check=True,
        )
    except subprocess.TimeoutExpired:
        return None
    return float(result.stdout.strip())


def test_adversarial_scans_finish_under_one_second() -> None:
    failures: list[str] = []
    for name, script in _adversarial_inputs():
        elapsed = _measure_scan(script)
        label = f">={_CHILD_TIMEOUT:.1f}s (watchdog)" if elapsed is None else f"{elapsed:.6f}s"
        print(f"scanner adversarial {name}: {label}")
        if elapsed is None or elapsed >= 1.0:
            failures.append(f"{name}: {label}")
    assert not failures, "scanner exceeded the 1 second bound: " + ", ".join(failures)


@pytest.mark.parametrize("script", ["x" * 8193, "curl " + "x" * 8190])
def test_overlong_line_is_denied(script: str) -> None:
    from supervisor.script_scanner import scan_script

    assert scan_script(script) is False


def test_multiline_benign_script_passes() -> None:
    from supervisor.script_scanner import scan_script

    assert scan_script("#!/bin/sh\nprintf 'hello\\n'\necho done\n") is True


def test_handler_timeout_does_not_stop_scanner_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    started = threading.Event()
    finished = threading.Event()

    def slow_scan(_script: object) -> bool:
        started.set()
        time.sleep(0.15)
        finished.set()
        return True

    monkeypatch.setattr("supervisor.request_handler.scan_script", slow_scan)
    handler = RequestHandler(timeout=0.01)
    snapshot = PolicySnapshot(PolicySet(), "d" * 64, "timeout-test", None)

    async def request() -> tuple[dict[str, str | bool] | None, bool]:
        verdict = await handler.handle(
            "session",
            {
                "schema_version": 1,
                "id": "slow-scan",
                "type": "exec.request",
                "payload": {
                    "command": "python3 x.py",
                    "cwd": "/workspace",
                    "script": "print('x')",
                },
            },
            snapshot,
        )
        return verdict, finished.is_set()

    verdict, scanner_was_already_finished = asyncio.run(request())
    assert started.is_set()
    assert scanner_was_already_finished is False
    assert verdict == {"id": "slow-scan", "allow": False}
    assert finished.wait(timeout=0.5)
