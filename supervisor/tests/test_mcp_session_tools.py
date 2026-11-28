"""Session capabilities use the same durable, fail-closed MCP lifecycle."""

import json
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any, Literal, cast
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.audit import AuditError, AuditWriter, verify
from supervisor.mcp_contract import INVALID_ARGUMENTS, fixed_error
from supervisor.policy import CapabilityMatch, PolicyEvent, PolicySet, Rule
from test_api import AUTH, CONTROL_TOKEN
from test_mcp_write import (
    DENIED,
    POLICY_NAME,
    RULE_ID,
    RULE_TEXT,
    Rig,
    log_events,
)
from test_mcp_write import rig as rig

from supervisor import __version__

KEY = "AKIAIOSFODNN7EXAMPLE"  # Documented AWS example access key; test fixture only.


def history(rig: Rig) -> tuple[Any, ...]:
    return rig.manager.task_history(UUID(rig.session_id))


def deny_capability(rig: Rig, tool: Literal["begin_task", "session_info"]) -> None:
    holder = cast(FastAPI, rig.http.app).state.policy_holders[UUID(rig.session_id)]
    original = holder.get()
    rule = Rule(id=RULE_ID, kind="hard_deny", note=RULE_TEXT, match=CapabilityMatch(name=tool))
    holder.swap(
        replace(
            original,
            policy_set=PolicySet(
                (rule, *(r for r in original.policy_set.rules if r.id != RULE_ID))
            ),
        )
    )


def test_begin_task_order_redaction_and_exact_output(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    append = rig.manager.append_task
    call_id = str(uuid4())

    def append_checked(*args: Any, **kwargs: Any) -> Any:
        assert [e["type"] for e in log_events(rig.log, call_id)] == ["mcp.authorized"]
        assert verify(rig.log).valid
        return append(*args, **kwargs)

    monkeypatch.setattr(rig.manager, "append_task", append_checked)
    summary = f"Review {KEY} {POLICY_NAME} {RULE_ID} {RULE_TEXT}"
    result, _ = rig.call("begin_task", {"summary": summary}, call_id=call_id, client="claude-code")
    assert result["structuredContent"] == {"recorded": True}
    assert json.loads(result["content"][0]["text"]) == {"recorded": True}
    assert KEY not in history(rig)[0].summary
    auth, completion = log_events(rig.log, call_id)
    assert auth["redacted"] and completion["redacted"]
    assert completion["task_context"]["request_id"] == call_id
    assert completion["task_context"]["summary"] == history(rig)[0].summary
    assert completion["client"] == "claude-code"
    assert set(auth["arguments"]) == {"summary_sha256", "summary_bytes"}
    assert KEY not in rig.log.read_text()
    page = rig.http.get(f"/session/{rig.session_id}/events", headers=AUTH).json()
    assert page["task_context"]["summary"] == history(rig)[0].summary
    assert rig.dispatched == []


def test_repeated_tasks_cap_and_durable_replay(rig: Rig) -> None:
    ids = []
    for i in range(101):
        result, call_id = rig.call("begin_task", {"summary": f"task {i}"})
        assert not result["isError"]
        ids.append(call_id)
    tasks = history(rig)
    assert [t.summary for t in tasks] == [f"task {i}" for i in range(1, 101)]
    assert [str(t.request_id) for t in tasks] == ids[1:]
    assert [t.timestamp for t in tasks] == sorted(t.timestamp for t in tasks)
    rig.stop()
    assert verify(rig.log, anchor=True).valid
    with TestClient(create_app(CONTROL_TOKEN, audit_root=rig.root)) as restarted:
        page = restarted.get(f"/session/{rig.session_id}/events?after_seq=-1", headers=AUTH).json()
    entries = [
        row["event"]["task_context"] for row in page["events"] if "task_context" in row["event"]
    ]
    assert [e["summary"] for e in entries] == [f"task {i}" for i in range(101)]
    assert page["task_context"]["summary"] == "task 100"


@pytest.mark.parametrize(
    "tool,args", [("begin_task", {"summary": "private summary"}), ("session_info", {})]
)
def test_policy_denial_and_inactive(
    rig: Rig, tool: Literal["begin_task", "session_info"], args: dict[str, Any]
) -> None:
    deny_capability(rig, tool)
    result, call_id = rig.call(tool, args)
    assert result == DENIED
    assert log_events(rig.log, call_id)[-1]["decision"] == "declined"
    assert history(rig) == ()
    rig.stop()
    assert rig.call(tool, args)[0] == fixed_error("no_active_session")
    assert rig.dispatched == []


@pytest.mark.parametrize(
    "tool,args",
    [
        ("begin_task", {}),
        ("begin_task", {"summary": "submitted-value", "extra": "submitted-value"}),
        ("begin_task", {"summary": 12345}),
        ("begin_task", {"summary": "x" * 1001}),
        ("begin_task", {"summary": ""}),
        ("session_info", {"extra": "submitted-value"}),
    ],
)
def test_invalid_arguments_are_value_free(rig: Rig, tool: str, args: dict[str, Any]) -> None:
    result, call_id = rig.call(tool, args)
    assert result == {"isError": True, "content": [{"type": "text", "text": INVALID_ARGUMENTS}]}
    events = log_events(rig.log, call_id)
    assert events and all(e["arguments"] == {} for e in events)
    assert "submitted-value" not in json.dumps(events)
    assert "12345" not in json.dumps(events)
    assert history(rig) == () and rig.dispatched == []


def test_summary_catalog_limit_is_characters(rig: Rig) -> None:
    assert not rig.call("begin_task", {"summary": "🙂" * 1000})[0]["isError"]
    assert history(rig)[0].summary == "🙂" * 1000


@pytest.mark.parametrize("tool", ["begin_task", "session_info"])
@pytest.mark.parametrize("phase", ["before", "after"])
def test_audit_failure_is_bare_decline_without_replay(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, tool: str, phase: str
) -> None:
    record = AuditWriter.record_durable
    fail_type = "mcp.authorized" if phase == "before" else "mcp.completed"

    async def fail(self: AuditWriter, event: Any, timeout: float) -> None:
        if event.get("tool") == tool and event.get("type") == fail_type:
            raise AuditError(0, "distinct executor diagnostics")
        await record(self, event, timeout)

    monkeypatch.setattr(AuditWriter, "record_durable", fail)
    args = {"summary": "new task"} if tool == "begin_task" else {}
    result, call_id = rig.call(tool, args)
    if tool == "session_info" and phase == "before":
        # Read-only session_info writes just its completion record before returning.
        assert not result["isError"]
        return
    assert result == DENIED
    assert len(history(rig)) == int(tool == "begin_task" and phase == "after")
    assert rig.call(tool, args, call_id=call_id)[0] == DENIED
    assert len(history(rig)) == int(tool == "begin_task" and phase == "after")
    assert rig.dispatched == []


def test_session_info_exact_fields_filtered_and_single_durable_record(rig: Rig) -> None:
    result, call_id = rig.call("session_info", {})
    info = result["structuredContent"]
    assert set(info) == {"project_name", "image", "policy_name", "started_at", "version"}
    assert info["version"] == __version__
    assert info["policy_name"] == POLICY_NAME
    assert json.loads(result["content"][0]["text"]) == info
    assert len(log_events(rig.log, call_id)) == 1
    assert log_events(rig.log, call_id)[0]["type"] == "mcp.completed"
    rig.manager.bind_mcp_info(UUID(rig.session_id), KEY, KEY, KEY)
    rig.manager.start_mcp_info(UUID(rig.session_id), datetime.now(UTC))
    result, call_id = rig.call("session_info", {})
    assert KEY not in json.dumps(result)
    assert log_events(rig.log, call_id)[0]["redacted"] is True
    assert history(rig) == () and rig.dispatched == []


def test_capability_default_deny_and_hard_deny_precedence() -> None:
    event = PolicyEvent(kind="capability", capability="begin_task")
    allow = Rule(id="allow", kind="allow", match=CapabilityMatch(name="begin_task"))
    deny = Rule(id="deny", kind="hard_deny", match=CapabilityMatch(name="begin_task"))
    assert not PolicySet().evaluate(event).allow
    assert PolicySet((allow,)).evaluate(event).allow
    assert not PolicySet((allow, deny)).evaluate(event).allow
    assert (
        not PolicySet((allow,))
        .evaluate(PolicyEvent(kind="capability", capability="session_info"))
        .allow
    )
