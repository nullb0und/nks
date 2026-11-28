"""Exercise the production MCP write route and audit chain with a controlled executor."""

import asyncio
import hashlib
import json
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from threading import Event
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.audit import AuditError, AuditWriter, verify
from supervisor.executor import Executor, ExecutorUnavailable
from supervisor.file_broker import FileBroker
from supervisor.mcp_contract import INVALID_ARGUMENTS, ToolResult, fixed_error
from supervisor.mcp_endpoint import BRIDGE_VERSION_HEADER
from supervisor.policy import PolicySet
from supervisor.sessions import SessionManager
from test_api import AUTH, CONTROL_TOKEN

from supervisor import __version__

MCP_AUTH = {"Authorization": "Bearer mcp-test-token", BRIDGE_VERSION_HEADER: __version__}
WRITE_PATH = "/workspace/Allowed/file.txt"
CONTENT = "a private replacement 🙂"
POLICY_NAME = "distinct-mcp-policy"
RULE_ID = "distinct-write-rule"
RULE_TEXT = "distinct private policy prose"
BLOCKED_RULE_ID = "blocked"
PROTECTED_RULE_ID = "broad-protected-fixture"
READ_RULE_ID = "distinct-container-read-rule"
HOST_READ_RULE_ID = "distinct-broker-copy-read-rule"
PROTECTED_READ_RULE_ID = "broad-protected-read-fixture"
BLOCKED_LOG_RULE_ID = "distinct-command-log-deny-rule"
EXEC_RULE_ID = "distinct-guest-exec-allow"
EXEC_DENY_ID = "distinct-guest-exec-deny"
BLOCKED_LOG = "/workspace/.sa/logs/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa.txt"
FORBIDDEN_OUTPUT = (
    POLICY_NAME,
    RULE_ID,
    RULE_TEXT,
    BLOCKED_RULE_ID,
    PROTECTED_RULE_ID,
    READ_RULE_ID,
    HOST_READ_RULE_ID,
    PROTECTED_READ_RULE_ID,
    BLOCKED_LOG_RULE_ID,
    EXEC_RULE_ID,
    EXEC_DENY_ID,
    "distinct-begin-capability",
    "distinct-info-capability",
    "distinct executor diagnostics",
    CONTENT,
)
DENIED = fixed_error("declined")
OPERATION_ID = str(uuid4())


def assert_no_mcp_leaks(result: ToolResult, *, allow_policy_name: bool = False) -> None:
    serialized = json.dumps(result, ensure_ascii=False)
    for value in FORBIDDEN_OUTPUT:
        if allow_policy_name and value == POLICY_NAME:
            continue
        assert value not in serialized


def log_events(path: Path, call_id: str) -> list[dict[str, Any]]:
    return [
        event
        for line in path.read_text(encoding="utf-8").splitlines()
        if (event := json.loads(line)["event"]).get("request_id") == call_id
    ]


@dataclass
class Rig:
    http: TestClient
    session_id: str
    log: Path
    root: Path
    dispatched: list[tuple[UUID, str, dict[str, Any]]]
    manager: SessionManager

    def call(
        self,
        tool: str,
        arguments: dict[str, Any],
        *,
        call_id: str | None = None,
        client: str = "other",
        check_leaks: bool = True,
    ) -> tuple[ToolResult, str]:
        call_id = call_id or str(uuid4())
        response = self.http.post(
            f"/mcp/tools/{tool}",
            headers=MCP_AUTH,
            json={
                "call_id": call_id,
                "client": {"name": client, "version": "1.0.0"},
                "arguments": arguments,
            },
        )
        assert response.status_code == 200
        data: ToolResult = response.json()
        if check_leaks:
            assert_no_mcp_leaks(data, allow_policy_name=tool == "session_info")
        return data, call_id

    def write(
        self, path: str = WRITE_PATH, *, call_id: str | None = None
    ) -> tuple[ToolResult, str]:
        return self.call("write_file", {"path": path, "content": CONTENT}, call_id=call_id)

    def stop(self) -> None:
        assert self.http.post(f"/sessions/{self.session_id}/stop", headers=AUTH).status_code == 200


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Rig]:
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    (policy_dir / f"{POLICY_NAME}.yaml").write_text(
        f"""version: 1
preset: strict
default: deny
hard_deny:
  - id: {EXEC_DENY_ID}
    match: {{kind: exec, binary: rm}}
  - id: {BLOCKED_RULE_ID}
    match: {{kind: path, glob: /workspace/Allowed/blocked}}
  - id: {BLOCKED_LOG_RULE_ID}
    match: {{kind: path, glob: {BLOCKED_LOG}}}
allow:
  - id: distinct-begin-capability
    match: {{kind: capability, name: begin_task}}
  - id: distinct-info-capability
    match: {{kind: capability, name: session_info}}
  - id: {EXEC_RULE_ID}
    note: {RULE_TEXT}
    match: {{kind: exec, binary: "**"}}
  - id: {RULE_ID}
    note: {RULE_TEXT}
    match: {{kind: file_write, glob: /workspace/Allowed/**}}
  - id: {PROTECTED_RULE_ID}
    match: {{kind: file_write, glob: /workspace/.sa/**}}
  - id: {PROTECTED_READ_RULE_ID}
    match: {{kind: path, glob: /workspace/.sa/**}}
  - id: {READ_RULE_ID}
    match: {{kind: path, glob: /workspace/Allowed/**}}
  - id: {HOST_READ_RULE_ID}
    match: {{kind: path, glob: /host/Allowed/**}}
host_tools: {{default: deny, allow: []}}
""",
        encoding="utf-8",
    )
    dispatched: list[tuple[UUID, str, dict[str, Any]]] = []

    async def approved(
        _self: Executor,
        session_id: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None],
    ) -> dict[str, Any]:
        dispatched.append((session_id, kind, arguments))
        on_request_id(OPERATION_ID)
        return {"type": "fs.write.result", "bytes_written": len(arguments["content"].encode())}

    monkeypatch.setattr(Executor, "approved", approved)

    def unexpected_broker_call(*_args: object, **_kwargs: object) -> None:
        pytest.fail("MCP write slice dispatched to the host file broker")

    for method in ("prepare", "grant", "apply_change"):
        monkeypatch.setattr(FileBroker, method, unexpected_broker_call)
    manager = SessionManager()
    app = create_app(
        CONTROL_TOKEN, audit_root=tmp_path, mcp_token="mcp-test-token", sessions=manager
    )
    with TestClient(app) as http:
        created = http.post("/sessions", json={"policy_ref": POLICY_NAME}, headers=AUTH)
        assert created.status_code == 201, created.text
        session_id = created.json()["id"]
        assert http.post(f"/sessions/{session_id}/start", headers=AUTH).status_code == 200
        yield Rig(
            http,
            session_id,
            tmp_path / "sessions" / session_id / "audit.jsonl",
            tmp_path,
            dispatched,
            manager,
        )


def test_write_success_is_durable_before_dispatch(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    call_id = str(uuid4())
    approved = Executor.approved

    async def dispatch(
        self: Executor,
        session_id: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None],
    ) -> dict[str, Any]:
        assert verify(rig.log).valid
        assert [row["type"] for row in log_events(rig.log, call_id)] == ["mcp.authorized"]
        return await approved(self, session_id, kind, arguments, on_request_id=on_request_id)

    monkeypatch.setattr(Executor, "approved", dispatch)
    result, _ = rig.call(
        "write_file",
        {"path": WRITE_PATH, "content": CONTENT},
        call_id=call_id,
        client="claude-code",
    )
    size = len(CONTENT.encode())
    assert result == {
        "isError": False,
        "content": [{"type": "text", "text": json.dumps({"bytes_written": size})}],
        "structuredContent": {"bytes_written": size},
    }
    assert rig.dispatched == [
        (UUID(rig.session_id), "fs.write", {"path": WRITE_PATH, "content": CONTENT})
    ]
    rig.stop()
    assert verify(rig.log, anchor=True).valid
    assert CONTENT not in rig.log.read_text(encoding="utf-8")
    authorization, completion = log_events(rig.log, call_id)
    assert authorization["type"] == "mcp.authorized"
    assert completion["type"] == "mcp.completed"
    assert (
        completion["outcome"] == "completed" and completion["executor_request_id"] == OPERATION_ID
    )
    assert completion["latency_ms"] >= authorization["latency_ms"] >= 0
    for row in (authorization, completion):
        assert row["decision"] == "allowed"
        assert row["client"] == "claude-code"
        assert row["request_id"] == call_id
        assert row["tool"] == "write_file"
        assert row["rule_id"] == RULE_ID
        assert row["arguments"] == {
            "path": WRITE_PATH,
            "content_bytes": size,
            "content_sha256": hashlib.sha256(CONTENT.encode()).hexdigest(),
        }


@pytest.mark.parametrize(
    "path", ["/workspace/Other/x", "/workspace/allowed/file.txt", "/workspace/Allowed/blocked"]
)
def test_write_policy_denied(rig: Rig, path: str) -> None:
    result, call_id = rig.write(path)
    assert result == DENIED
    assert rig.dispatched == []
    (event,) = log_events(rig.log, call_id)
    assert event["decision"] == "declined" and event["outcome"] == "policy_denied"


@pytest.mark.parametrize(
    "path",
    [
        "/workspace/.sa/x",
        "/workspace/.sa",
        "/workspace/./.sa/x",
        "/workspace//.sa/x",
        "/workspace/a/../.sa/x",
        "/workspace/.sa/x/",
        "/workspace/.sa/",
    ],
)
def test_protected_write_declines_before_policy(
    rig: Rig,
    path: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Protected path reached policy evaluation")

    monkeypatch.setattr(PolicySet, "evaluate_all", fail)
    result, call_id = rig.write(path)
    assert result == DENIED
    assert rig.dispatched == []
    (event,) = log_events(rig.log, call_id)
    assert event["outcome"] == "protected_path"
    assert event["arguments"]["path"] in {"/workspace/.sa", "/workspace/.sa/x"}


@pytest.mark.parametrize(
    "arguments",
    [
        {"path": WRITE_PATH},
        {"path": WRITE_PATH, "content": CONTENT, "extra": RULE_TEXT},
        {"path": WRITE_PATH, "content": [CONTENT]},
        {"path": WRITE_PATH, "content": "🙂" * 262145},
        {"path": "/workspace/Allowed//x", "content": CONTENT},
        {"path": "/workspace/./.sa/x", "content": [CONTENT]},
    ],
)
def test_invalid_write_arguments_omit_values(rig: Rig, arguments: dict[str, Any]) -> None:
    result, call_id = rig.call("write_file", arguments)
    assert result == {"isError": True, "content": [{"type": "text", "text": INVALID_ARGUMENTS}]}
    assert rig.dispatched == []
    (event,) = log_events(rig.log, call_id)
    assert event["outcome"] == "invalid_arguments" and event["arguments"] == {}
    assert event["client"] == "other" and event["decision"] == "declined"


def test_invalid_envelope_preserves_only_valid_correlation(rig: Rig) -> None:
    call_id = str(uuid4())
    response = rig.http.post(
        "/mcp/tools/write_file",
        headers=MCP_AUTH,
        json={
            "call_id": call_id,
            "client": {"name": "claude-desktop", "version": "1.0.0"},
            "arguments": [CONTENT],
            "extra": RULE_TEXT,
        },
    )
    assert response.status_code == 200
    result = response.json()
    assert_no_mcp_leaks(result)
    assert "structuredContent" not in result
    assert result == {"isError": True, "content": [{"type": "text", "text": INVALID_ARGUMENTS}]}
    (event,) = log_events(rig.log, call_id)
    assert event["arguments"] == {} and event["client"] == "claude-desktop"
    assert rig.dispatched == []


def test_audit_failure_prevents_dispatch(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    durable = AuditWriter.record_durable

    async def reject_auth(self: AuditWriter, event: Mapping[str, Any], timeout: float) -> None:
        if event["type"] == "mcp.authorized":
            raise AuditError(0, RULE_TEXT)
        await durable(self, event, timeout)

    monkeypatch.setattr(AuditWriter, "record_durable", reject_auth)
    result, call_id = rig.write()
    assert result == DENIED
    assert rig.dispatched == []
    (event,) = log_events(rig.log, call_id)
    assert event["outcome"] == "authorization_audit_failed"


def test_completion_audit_failure_declines_without_replay(
    rig: Rig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    durable = AuditWriter.record_durable

    async def reject_completion(
        self: AuditWriter,
        event: Mapping[str, Any],
        timeout: float,
    ) -> None:
        if event["type"] == "mcp.completed" and "session_id" not in event:
            raise AuditError(0, RULE_TEXT)
        await durable(self, event, timeout)

    monkeypatch.setattr(AuditWriter, "record_durable", reject_completion)
    result, call_id = rig.write()
    assert result == DENIED
    assert rig.write(call_id=call_id)[0] == DENIED
    assert len(rig.dispatched) == 1
    assert [event["type"] for event in log_events(rig.log, call_id)] == ["mcp.authorized"]
    (fallback_log,) = (rig.root / "mcp" / "sessions").glob("*/audit.jsonl")
    assert verify(fallback_log).valid
    completion, duplicate = log_events(fallback_log, call_id)
    assert (
        completion["outcome"] == "completed" and completion["executor_request_id"] == OPERATION_ID
    )
    assert duplicate["outcome"] == "request_ignored"


@pytest.mark.parametrize(
    "failure", ["unavailable", "timeout", "invalid_reply", "handler_exception"]
)
def test_failed_dispatch_returns_bare_decline_without_replay(
    rig: Rig,
    failure: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def dispatch(
        _self: Executor,
        session_id: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None],
    ) -> dict[str, Any]:
        rig.dispatched.append((session_id, kind, arguments))
        if failure == "unavailable":
            raise ExecutorUnavailable("distinct executor diagnostics")
        on_request_id(OPERATION_ID)
        if failure == "timeout":
            raise TimeoutError("distinct executor diagnostics")
        if failure == "handler_exception":
            raise ValueError(RULE_TEXT)
        return {
            "type": "fs.write.result",
            "bytes_written": -1,
            "error": "distinct executor diagnostics",
        }

    monkeypatch.setattr(Executor, "approved", dispatch)
    result, call_id = rig.write()
    assert result == DENIED
    assert len(rig.dispatched) == 1
    authorization, completion = log_events(rig.log, call_id)
    assert authorization["decision"] == "allowed"
    assert completion["decision"] == "declined"
    assert completion["outcome"] == ("timeout" if failure == "timeout" else "executor_failure")
    assert completion["executor_request_id"] == (None if failure == "unavailable" else OPERATION_ID)
    assert rig.write(call_id=call_id)[0] == DENIED
    assert len(rig.dispatched) == 1


@pytest.mark.parametrize("stop", [False, True])
def test_cancel_or_stop_after_authorization_does_not_dispatch(
    rig: Rig,
    stop: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    durable = AuditWriter.record_durable
    authorized = Event()
    call_id = str(uuid4())

    async def wait_for_cancel(self: AuditWriter, event: Mapping[str, Any], timeout: float) -> None:
        await durable(self, event, timeout)
        if event["type"] == "mcp.authorized":
            authorized.set()
            await asyncio.Future[None]()

    monkeypatch.setattr(AuditWriter, "record_durable", wait_for_cancel)
    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(rig.write, call_id=call_id)
        assert authorized.wait(3)
        if stop:
            rig.stop()
            expected = DENIED
        else:
            cancel = rig.http.post(f"/mcp/cancel/{call_id}", headers=MCP_AUTH)
            assert cancel.status_code == 204
            expected = DENIED
        assert result.result(timeout=3)[0] == expected
    assert rig.dispatched == []
    assert [event["outcome"] for event in log_events(rig.log, call_id)] == [
        "authorized",
        "cancelled",
    ]


def test_inactive_write_is_audited_without_dispatch(rig: Rig) -> None:
    rig.stop()
    result, call_id = rig.write()
    assert result == fixed_error("no_active_session")
    assert rig.dispatched == []
    (unbound_log,) = (rig.root / "mcp" / "sessions").glob("*/audit.jsonl")
    assert verify(unbound_log).valid
    (event,) = log_events(unbound_log, call_id)
    assert event["outcome"] == "inactive_session" and event["client"] == "other"
    assert event["arguments"] == {
        "path": WRITE_PATH,
        "content_bytes": len(CONTENT.encode()),
        "content_sha256": hashlib.sha256(CONTENT.encode()).hexdigest(),
    }


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("list_project", {"path": "."}),
        ("open_project_file", {"path": "README.md"}),
        ("propose_project_change", {"path": "README.md", "content": CONTENT, "version": "opaque"}),
        ("get_report_data", {"code": "ABC1-2DE"}),
    ],
)
def test_unavailable_project_or_report_declines_without_dispatch(
    rig: Rig, tool: str, arguments: dict[str, Any]
) -> None:
    result, call_id = rig.call(tool, arguments)
    assert result == DENIED
    assert rig.dispatched == []
    path = rig.log
    if tool == "get_report_data":
        (path,) = (rig.root / "mcp/sessions").glob("*/audit.jsonl")
    event = log_events(path, call_id)[-1]
    assert event["tool"] == tool and event["decision"] == "declined"
    assert event["outcome"] == (
        "report_declined" if tool == "get_report_data" else "project_unavailable"
    )
    audit_text = json.dumps(event, ensure_ascii=False)
    assert CONTENT not in audit_text and "ABC1-2DE" not in audit_text
