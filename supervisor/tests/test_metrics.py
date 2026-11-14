"""Bounded handler metric behavior and fail-safe integration."""

import asyncio
from typing import Any

from supervisor.metrics import RequestMetrics
from supervisor.policy import ExecMatch, PolicySet, PolicySnapshot, Rule
from supervisor.request_handler import RequestHandler


def _snapshot() -> PolicySnapshot:
    policy = PolicySet(
        rules=(Rule(id="allow-ls", kind="allow", match=ExecMatch(binary="ls")),),
        permitted_roots=("/workspace",),
    )
    return PolicySnapshot(policy, "b" * 64, "metrics-test", None)


def _request(request_id: str, command: str = "ls") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "id": request_id,
        "type": "exec.request",
        "payload": {"command": command, "cwd": "/workspace"},
    }


def test_metrics_count_decisions_and_exclude_duplicates_from_deny_rate() -> None:
    async def run() -> dict[str, Any]:
        handler = RequestHandler()
        assert await handler.handle("s", _request("allow"), _snapshot()) == {
            "id": "allow",
            "allow": True,
        }
        assert await handler.handle("s", _request("deny", "rm -rf /workspace"), _snapshot()) == {
            "id": "deny",
            "allow": False,
        }
        assert await handler.handle("s", _request("deny", "ls"), _snapshot()) is None
        return handler.metrics_snapshot()

    metrics = asyncio.run(run())
    assert metrics["total_requests"] == 3
    assert metrics["decision_count"] == 2
    assert metrics["denied_requests"] == 1
    assert metrics["deny_rate"] == 0.5
    assert metrics["ignored_duplicates"] == 1
    assert 0.0 < metrics["requests_per_second"] <= 3.0


def test_percentiles_are_sane_and_sample_memory_is_bounded() -> None:
    metrics = RequestMetrics(latency_capacity=10, request_window_capacity=12)
    for latency in range(100):
        metrics.record_decision(allow=True, latency_ms=float(latency))
    snapshot = metrics.snapshot()
    assert snapshot["latency_samples"] == 10
    assert snapshot["decision_latency_ms"] == {"p50": 94.0, "p95": 99.0, "p99": 99.0}
    assert metrics._latencies.maxlen == 10
    assert metrics._request_times.maxlen == 12


def test_metrics_failure_does_not_change_verdict() -> None:
    handler = RequestHandler()

    def fail(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("metrics unavailable")

    handler._metrics.record_decision = fail  # type: ignore[method-assign]
    verdict = asyncio.run(handler.handle("s", _request("still-allowed"), _snapshot()))
    assert verdict == {"id": "still-allowed", "allow": True}


def test_snapshot_is_a_plain_dict() -> None:
    assert isinstance(RequestHandler().metrics_snapshot(), dict)
