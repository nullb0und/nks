"""The production MCP read route, with in-memory executor replies."""

import asyncio
import hashlib
import json
from collections.abc import Awaitable, Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from typing import Any
from uuid import UUID, uuid4

import pytest
from supervisor.audit import AuditError, AuditWriter, verify
from supervisor.executor import Executor, ExecutorUnavailable
from supervisor.mcp_contract import INVALID_ARGUMENTS, ToolResult, fixed_error
from supervisor.policy import PolicySet
from supervisor.secret_filter import REDACTION, filter_secrets
from test_mcp_write import (
    BLOCKED_LOG,
    DENIED,
    FORBIDDEN_OUTPUT,
    MCP_AUTH,
    Rig,
    log_events,
)
from test_mcp_write import rig as rig

from supervisor import mcp_read

READ_PATH = "/workspace/Allowed/file.txt"
HOST_PATH = "/host/Allowed/file.txt"
LOG_PATH = "/workspace/.sa/logs/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb.txt"
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"
CHUNK = mcp_read.READ_CHUNK_BYTES


def fake_reader(
    rig: Rig,
    monkeypatch: pytest.MonkeyPatch,
    data: bytes = b"",
    *,
    before_reply: Callable[[int], Awaitable[None]] | None = None,
    incomplete: bool = False,
) -> list[str]:
    operations: list[str] = []

    async def approved(
        _self: Executor,
        session: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None],
    ) -> dict[str, Any]:
        assert kind == "fs.read" and str(session) == rig.session_id
        rig.dispatched.append((session, kind, arguments))
        operation = str(uuid4())
        operations.append(operation)
        on_request_id(operation)
        offset, limit = arguments["offset"], arguments["limit"]
        if before_reply is not None:
            await before_reply(offset)
        content = data[offset : offset + limit].decode("utf-8", errors="ignore")
        next_offset = offset + len(content.encode())
        return {
            "type": "fs.read.result",
            "request_id": operation,
            "content": content,
            "next_offset": next_offset + int(incomplete),
            "eof": next_offset == len(data),
        }

    monkeypatch.setattr(Executor, "approved", approved)
    return operations


def assert_page(result: ToolResult, content: str, next_offset: int, eof: bool) -> None:
    data = {"content": content, "next_offset": next_offset, "eof": eof}
    assert result == {
        "isError": False,
        "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
        "structuredContent": data,
    }


def test_read_defaults_and_correlated_durable_audit(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = "test fixture only 🙂".encode()
    call_id = str(uuid4())

    async def check_authorization(_offset: int) -> None:
        assert verify(rig.log).valid
        assert [event["type"] for event in log_events(rig.log, call_id)] == ["mcp.authorized"]

    operations = fake_reader(rig, monkeypatch, data, before_reply=check_authorization)
    result, _ = rig.call("read_file", {"path": READ_PATH}, call_id=call_id, client="claude-desktop")
    assert_page(result, data.decode(), len(data), True)
    assert [payload for _, _, payload in rig.dispatched] == [
        {"path": READ_PATH, "offset": 0, "limit": CHUNK}
    ]
    rig.stop()
    assert verify(rig.log, anchor=True).valid
    auth, completion = log_events(rig.log, call_id)
    for event in (auth, completion):
        assert event["arguments"] == {"path": READ_PATH, "offset": 0, "limit": CHUNK}
        assert event["tool"] == "read_file" and event["client"] == "claude-desktop"
        assert event["request_id"] == call_id and event["decision"] == "allowed"
    assert completion["latency_ms"] >= auth["latency_ms"] >= 0
    assert completion["type"] == "mcp.completed" and completion["outcome"] == "completed"
    assert completion["executor_request_id"] == operations[0]
    assert completion["executor_request_ids"] == operations
    assert completion["content_bytes"] == len(data)
    assert completion["content_sha256"] == hashlib.sha256(data).hexdigest()
    assert data not in rig.log.read_bytes()


def test_read_slice_keeps_original_utf8_offsets(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_reader(rig, monkeypatch, "a🙂öz".encode())
    result, _ = rig.call("read_file", {"path": HOST_PATH, "offset": 1, "limit": 5})
    assert_page(result, "🙂", 5, False)
    result, _ = rig.call("read_file", {"path": HOST_PATH, "offset": 5, "limit": 3})
    assert_page(result, "öz", 8, True)
    assert rig.dispatched[0][2] == {"path": HOST_PATH, "offset": 0, "limit": CHUNK}


@pytest.mark.parametrize(("offset", "limit"), [(2, 8), (1, 3), (7, 1)])
def test_read_declines_invalid_file_range(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, offset: int, limit: int
) -> None:
    fake_reader(rig, monkeypatch, "a🙂z".encode())
    result, call_id = rig.call("read_file", {"path": READ_PATH, "offset": offset, "limit": limit})
    assert result == DENIED
    assert log_events(rig.log, call_id)[-1]["outcome"] == "invalid_file_range"


@pytest.mark.parametrize("path", ["/workspace/Other.txt", BLOCKED_LOG])
def test_read_policy_declines_without_dispatch(rig: Rig, path: str) -> None:
    result, call_id = rig.call("read_file", {"path": path})
    assert result == DENIED and rig.dispatched == []
    assert log_events(rig.log, call_id)[-1]["outcome"] == "policy_denied"


def test_canonical_command_log_can_be_allowed_by_policy(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_reader(rig, monkeypatch, f"log {AWS_EXAMPLE}\n".encode())
    result, _ = rig.call("read_file", {"path": LOG_PATH})
    assert_page(result, f"log {REDACTION}\n", 25, True)
    assert rig.dispatched[0][2]["path"] == LOG_PATH


@pytest.mark.parametrize(
    "path",
    [
        "/workspace/.sa/logs/../x",
        "/workspace/.sa/logs/a/b.txt",
        "/workspace/.sa/other",
        "/workspace/.sa",
        "/workspace/.sa/",
        "/workspace/.sa/logs/other.txt",
        "/workspace/.sa/logs/BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB.txt",
        "/workspace//.sa/logs/other.txt",
    ],
)
def test_internal_read_floor_precedes_policy(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Protected path reached policy evaluation")

    monkeypatch.setattr(PolicySet, "evaluate_all", fail)
    result, call_id = rig.call("read_file", {"path": path})
    assert result == DENIED and rig.dispatched == []
    assert log_events(rig.log, call_id)[-1]["outcome"] == "protected_path"


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"path": READ_PATH, "extra": AWS_EXAMPLE},
        {"path": [READ_PATH]},
        {"path": READ_PATH, "offset": "0"},
        {"path": READ_PATH, "offset": -1},
        {"path": READ_PATH, "limit": 0},
        {"path": READ_PATH, "limit": CHUNK + 1},
    ],
)
def test_invalid_read_arguments_are_audited_without_values(
    rig: Rig, arguments: dict[str, Any]
) -> None:
    result, call_id = rig.call("read_file", arguments)
    assert result == {"isError": True, "content": [{"type": "text", "text": INVALID_ARGUMENTS}]}
    assert rig.dispatched == []
    (event,) = log_events(rig.log, call_id)
    assert event["outcome"] == "invalid_arguments" and event["arguments"] == {}


def test_filter_returns_character_spans_in_original_text() -> None:
    filtered = filter_secrets(f"🙂 {AWS_EXAMPLE} end")
    assert filtered.text == f"🙂 {REDACTION} end"
    assert filtered.changed and list(filtered.spans) == [(2, 2 + len(AWS_EXAMPLE))]
    assert not filter_secrets("ordinary text").changed


def test_read_masks_example_aws_key_and_audits_redaction(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = f"🙂 before {AWS_EXAMPLE} after"
    fake_reader(rig, monkeypatch, content.encode())
    result, call_id = rig.call("read_file", {"path": READ_PATH})
    assert_page(result, f"🙂 before {REDACTION} after", len(content.encode()), True)
    assert AWS_EXAMPLE not in rig.log.read_text()
    assert log_events(rig.log, call_id)[-1]["redacted"] is True


def test_read_masks_both_pages_when_key_spans_chunk_and_page_boundaries(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    prefix = b"x" * (CHUNK - 13) + b" "
    content = prefix + AWS_EXAMPLE.encode() + b" tail"
    operations = fake_reader(rig, monkeypatch, content)
    first, first_id = rig.call("read_file", {"path": READ_PATH})
    assert_page(first, prefix.decode() + REDACTION, CHUNK, False)
    second, second_id = rig.call("read_file", {"path": READ_PATH, "offset": CHUNK})
    assert_page(second, f"{REDACTION} tail", len(content), True)
    assert [payload["offset"] for _, _, payload in rig.dispatched] == [0, CHUNK, 0, CHUNK]
    for call_id, expected in ((first_id, operations[:2]), (second_id, operations[2:])):
        completion = log_events(rig.log, call_id)[-1]
        assert completion["redacted"] is True and completion["executor_request_ids"] == expected


def test_read_inside_secret_masks_entire_intersection(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_reader(rig, monkeypatch, f"before {AWS_EXAMPLE} after".encode())
    result, call_id = rig.call("read_file", {"path": READ_PATH, "offset": 9, "limit": 1})
    assert_page(result, REDACTION, 10, False)
    assert log_events(rig.log, call_id)[-1]["redacted"] is True
    result, call_id = rig.call("read_file", {"path": READ_PATH, "limit": 6})
    assert_page(result, "before", 6, False)
    assert "redacted" not in log_events(rig.log, call_id)[-1]


def test_expanding_masks_keep_result_in_catalog_and_resume_at_original_offset(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = b"token=x " * (CHUNK // 8)
    fake_reader(rig, monkeypatch, data)
    first, _ = rig.call("read_file", {"path": READ_PATH})
    page = first["structuredContent"]
    next_offset = page["next_offset"]
    assert 0 < next_offset < len(data) and page["eof"] is False
    assert len(page["content"].encode()) <= CHUNK
    second, _ = rig.call("read_file", {"path": READ_PATH, "offset": next_offset})
    assert second["structuredContent"]["eof"] is True
    assert page["content"] + second["structuredContent"]["content"] == (REDACTION + " ") * (
        CHUNK // 8
    )


def test_over_scan_cap_declines_without_dispatching_an_extra_chunk(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mcp_read, "READ_SCAN_CAP", CHUNK)
    fake_reader(rig, monkeypatch, b"x" * (CHUNK + 1))
    result, call_id = rig.call("read_file", {"path": READ_PATH})
    assert result == DENIED and len(rig.dispatched) == 1
    assert log_events(rig.log, call_id)[-1]["outcome"] == "scan_limit"


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (ExecutorUnavailable("distinct executor diagnostics"), "executor_failure"),
        (TimeoutError("distinct executor diagnostics"), "timeout"),
        (RuntimeError("distinct executor diagnostics"), "executor_failure"),
    ],
)
def test_mid_read_failure_is_correlated_and_not_replayed(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, failure: Exception, expected: str
) -> None:
    async def fail(offset: int) -> None:
        if offset:
            raise failure

    operations = fake_reader(rig, monkeypatch, b"x" * (CHUNK + 22), before_reply=fail)
    result, call_id = rig.call("read_file", {"path": READ_PATH})
    assert result == DENIED
    auth, completion = log_events(rig.log, call_id)
    assert auth["type"] == "mcp.authorized" and completion["type"] == "mcp.completed"
    assert completion["outcome"] == expected and completion["executor_request_ids"] == operations
    assert len(operations) == 2
    assert rig.call("read_file", {"path": READ_PATH}, call_id=call_id)[0] == DENIED
    assert len(operations) == 2


def test_invalid_chunk_cursor_declines(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_reader(rig, monkeypatch, b"incomplete", incomplete=True)
    result, call_id = rig.call("read_file", {"path": READ_PATH})
    assert result == DENIED
    assert log_events(rig.log, call_id)[-1]["outcome"] == "incomplete_file"


@pytest.mark.parametrize("stop", [False, True])
def test_read_cancellation_and_inactive_session_decline(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, stop: bool
) -> None:
    started = Event()

    async def wait_for_cancel(_offset: int) -> None:
        started.set()
        await asyncio.Future[None]()

    operations = fake_reader(rig, monkeypatch, before_reply=wait_for_cancel)
    call_id = str(uuid4())
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(rig.call, "read_file", {"path": READ_PATH}, call_id=call_id)
        assert started.wait(3)
        if stop:
            rig.stop()
        else:
            assert rig.http.post(f"/mcp/cancel/{call_id}", headers=MCP_AUTH).status_code == 204
        assert pending.result(timeout=3)[0] == DENIED
    finished = log_events(rig.log, call_id)[-1]
    assert finished["outcome"] == "cancelled" and finished["executor_request_ids"] == operations
    assert len(operations) == 1
    if stop:
        result, inactive_id = rig.call("read_file", {"path": READ_PATH})
        assert result == fixed_error("no_active_session") and len(operations) == 1
        (unbound_log,) = (rig.root / "mcp" / "sessions").glob("*/audit.jsonl")
        (event,) = log_events(unbound_log, inactive_id)
        assert event["type"] == "mcp.completed" and event["outcome"] == "inactive_session"


def test_failed_authorization_audit_prevents_read(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    durable = AuditWriter.record_durable

    async def fail(self: AuditWriter, event: Mapping[str, Any], timeout: float) -> None:
        if event["type"] == "mcp.authorized":
            raise AuditError(0, "distinct executor diagnostics")
        await durable(self, event, timeout)

    monkeypatch.setattr(AuditWriter, "record_durable", fail)
    result, call_id = rig.call("read_file", {"path": READ_PATH})
    assert result == DENIED and rig.dispatched == []
    assert log_events(rig.log, call_id)[-1]["outcome"] == "authorization_audit_failed"


def test_policy_strings_are_returned_only_if_read_from_user_file(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    # These strings are user-controlled file bytes here, so their presence is intentional.
    # All other read tests check both MCP representations for supervisor policy metadata leaks.
    user_text = "\n".join(FORBIDDEN_OUTPUT)
    fake_reader(rig, monkeypatch, user_text.encode())
    result, _ = rig.call("read_file", {"path": READ_PATH}, check_leaks=False)
    assert_page(result, user_text, len(user_text.encode()), True)
