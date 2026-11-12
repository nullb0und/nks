"""Paced 100 requests/second run through the real policy and audit writer."""

import asyncio
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

from supervisor.audit import AuditWriter, verify
from supervisor.policy import ExecMatch, PolicySet, PolicySnapshot, Rule
from supervisor.request_handler import RequestHandler

_STARTED = "2026-11-12T00:00:00+00:00"
_COUNT = 500
_RATE = 100


def test_500_requests_at_100_per_second(tmp_path: Path) -> None:
    async def run() -> tuple[dict[str, Any], list[dict[str, str | bool]], Path]:
        session_id = uuid4()
        writer = await AuditWriter.open(tmp_path, session_id, started_at=_STARTED)
        policy = PolicySet(
            rules=(
                Rule(id="deny-rm", kind="hard_deny", match=ExecMatch(binary="rm")),
                Rule(id="allow-ls", kind="allow", match=ExecMatch(binary="ls")),
            ),
            permitted_roots=("/workspace",),
        )
        snapshot = PolicySnapshot(policy, "c" * 64, "load-test", None)
        handler = RequestHandler()
        verdicts: list[dict[str, str | bool]] = []
        loop = asyncio.get_running_loop()
        started = loop.time()
        for index in range(_COUNT):
            target = started + index / _RATE
            await asyncio.sleep(max(0.0, target - loop.time()))
            allow_command = index % 2 == 0
            command = "ls -l" if allow_command else "rm -rf /workspace"
            verdict = await handler.handle(
                str(session_id),
                {
                    "schema_version": 1,
                    "id": f"load-{index}",
                    "type": "exec.request",
                    "payload": {"command": command, "cwd": "/workspace"},
                },
                snapshot,
                audit_writer=writer,
                audit_required=True,
            )
            assert verdict is not None
            assert verdict == {"id": f"load-{index}", "allow": allow_command}
            verdicts.append(verdict)
        metrics = handler.metrics_snapshot()
        await writer.close()
        audit_path = tmp_path / "sessions" / str(session_id) / "audit.jsonl"
        print(
            "load measured decision p95_ms="
            f"{metrics['decision_latency_ms']['p95']:.3f}; "
            f"elapsed_s={loop.time() - started:.3f}"
        )
        return metrics, verdicts, audit_path

    metrics, verdicts, audit_path = asyncio.run(run())
    assert len(verdicts) == _COUNT
    assert metrics["total_requests"] == _COUNT
    assert metrics["denied_requests"] == _COUNT // 2
    assert metrics["deny_rate"] == 0.5
    assert metrics["ignored_duplicates"] == 0
    assert metrics["decision_latency_ms"]["p95"] < 100.0

    audit_events = [
        json.loads(line)["event"] for line in audit_path.read_text(encoding="utf-8").splitlines()
    ]
    decisions = [event for event in audit_events if event.get("type") == "policy.verdict"]
    assert len(decisions) == _COUNT
    expected = {f"load-{index}": index % 2 == 0 for index in range(_COUNT)}
    assert all(event["allow"] is expected[event["request_id"]] for event in decisions)
    assert verify(audit_path).valid
