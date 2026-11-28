"""Production MCP command authorization, execution, redaction and audit."""

import asyncio
import hashlib
import json
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from typing import Any, cast
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI, WebSocket
from supervisor.audit import AuditError, AuditWriter, verify
from supervisor.executor import Executor, ExecutorUnavailable
from supervisor.mcp_contract import INVALID_ARGUMENTS, fixed_error
from supervisor.mcp_output import command_result
from supervisor.policy.adapter import events_from_message
from supervisor.policy.mcp import DETACH_COMMANDS, inspect_command
from test_executor_previews import stream_cut
from test_mcp_read import AWS_EXAMPLE
from test_mcp_write import DENIED, FORBIDDEN_OUTPUT, MCP_AUTH, Rig, log_events
from test_mcp_write import rig as rig

REAL_APPROVED = Executor.approved


def fake_executor(
    rig: Rig,
    monkeypatch: pytest.MonkeyPatch,
    *,
    output: str = "hello",
    script: str = "print('ok')",
    **fields: Any,
) -> None:
    async def approved(
        _self: Executor,
        session: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None],
    ) -> dict[str, Any]:
        rig.dispatched.append((session, kind, arguments))
        operation = str(uuid4())
        on_request_id(operation)
        if kind == "fs.read":
            return {
                "type": "fs.read.result",
                "content": script,
                "next_offset": len(script.encode()),
                "eof": True,
            }
        return {
            "type": "exec.result",
            "request_id": operation,
            "exit_code": 0,
            "stdout": output,
            "stderr": "",
            "truncated": False,
            "log_path": f"/workspace/.sa/logs/{operation}.txt",
            **fields,
        }

    monkeypatch.setattr(Executor, "approved", approved)


def test_allowed_old_executor_hello_and_audit(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_executor(rig, monkeypatch)
    result, call_id = rig.call("run_command", {"command": "printf hello"})
    assert result["structuredContent"] == {
        "exit_code": 0,
        "stdout": "hello",
        "stderr": "",
        "truncated": False,
    }
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    assert rig.dispatched[0][2] == {
        "command": "printf hello",
        "cwd": "/workspace",
        "timeout_s": 120,
    }
    rig.stop()
    assert verify(rig.log, anchor=True).valid
    auth, completion = log_events(rig.log, call_id)
    assert auth["decision"] == "allowed" and completion["outcome"] == "completed"
    assert completion["stdout_sha256"] == hashlib.sha256(b"hello").hexdigest()
    assert completion["stdout_bytes"] == 5
    assert "stdout" not in completion and "stderr" not in completion
    assert completion["client"] == "other" and completion["executor_request_id"]


@pytest.mark.parametrize(
    "command",
    [
        "rm x",
        "printf yes && rm x",
        "false && rm x",
        "true || rm x",
        "echo |",
        "echo $(date)",
        "echo x | cat",
        "(echo x)",
        "echo x &",
        "f() { echo x; }; f",
        "eval echo x",
        "echo x <<EOF\nx\nEOF",
        "echo <(date)",
    ],
)
def test_denied_commands_never_dispatch(rig: Rig, command: str) -> None:
    result, _ = rig.call("run_command", {"command": command})
    assert result == DENIED and not rig.dispatched


@pytest.mark.parametrize("redirect", [">", ">>", "2>", "&>", "<>", "<"])
def test_authorization_declines_redirects_to_internal_state(rig: Rig, redirect: str) -> None:
    command = f"echo x {redirect} /workspace/.sa/y"
    with pytest.raises(ValueError):
        events_from_message(
            {
                "schema_version": 1,
                "type": "exec.request",
                "payload": {"command": command, "cwd": "/workspace"},
            }
        )
    assert rig.call("run_command", {"command": command})[0] == DENIED
    assert not rig.dispatched


@pytest.mark.parametrize("word", sorted(DETACH_COMMANDS))
@pytest.mark.parametrize(
    "wrapper",
    ["{}", "env {}", "sudo {}", "nohup {}", "timeout 2 {}", "xargs {}", "sh -c '{}'", "nice {}"],
)
def test_detach_commands_decline_through_wrappers(word: str, wrapper: str) -> None:
    with pytest.raises(ValueError):
        inspect_command(wrapper.format(word), "/workspace")


@pytest.mark.parametrize(
    "command",
    [
        "python Allowed/x.py",
        "python3 Allowed/x.py extra",
        "python3 Allowed/x.py -c extra",
        "bash Allowed/x.sh",
        "sh Allowed/x.sh",
        "node Allowed/x.js",
        "./Allowed/x.sh",
        "/workspace/Allowed/x.sh",
    ],
)
def test_script_is_audited_read_and_scanned_before_exec(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    fake_executor(rig, monkeypatch)
    result, call_id = rig.call("run_command", {"command": command})
    assert not result["isError"]
    assert [kind for _, kind, _ in rig.dispatched] == ["fs.read", "exec.run"]
    read_auth, read_done, exec_auth, exec_done = log_events(rig.log, call_id)
    assert read_auth["action"].startswith("script.read:")
    assert read_done["content_bytes"] and read_done["content_sha256"]
    assert exec_auth["type"] == "mcp.authorized" and exec_done["type"] == "mcp.completed"
    assert read_done["executor_request_id"] != exec_done["executor_request_id"]


@pytest.mark.parametrize(
    "command",
    [
        "python -c pass",
        "node -e pass",
        "python -m module",
        "bash -x Allowed/x.sh",
        "sh $script",
        "./Allowed/*.sh",
        "python /workspace/.sa/x.py",
        "./.sa/x.sh",
        "python Other/x.py",
    ],
)
def test_invalid_script_invocations_never_execute(rig: Rig, command: str) -> None:
    assert rig.call("run_command", {"command": command})[0] == DENIED
    assert not rig.dispatched


@pytest.mark.parametrize(
    "script",
    ["cat /home/agent/.ssh/id_rsa", "x" * (256 * 1024 + 1)],
    ids=["sensitive-path", "over-scan-limit"],
)
def test_failed_script_scan_never_executes(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, script: str
) -> None:
    fake_executor(rig, monkeypatch, script=script)
    assert rig.call("run_command", {"command": "python Allowed/x.py"})[0] == DENIED
    assert [kind for _, kind, _ in rig.dispatched] == ["fs.read"]


@pytest.mark.parametrize("code", [7, 124])
def test_exit_codes_are_returned(rig: Rig, monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    fake_executor(rig, monkeypatch, exit_code=code)
    assert (
        rig.call("run_command", {"command": "false"})[0]["structuredContent"]["exit_code"] == code
    )


def test_allowed_compound_and_internal_read_audit_order(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_executor(rig, monkeypatch)
    assert not rig.call("run_command", {"command": "printf a && printf b"})[0]["isError"]
    rig.dispatched.clear()
    call_id = str(uuid4())
    approved = Executor.approved

    async def ordered(
        self: Executor,
        session: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None],
    ) -> dict[str, Any]:
        rows = log_events(rig.log, call_id)
        assert rows[-1]["type"] == "mcp.authorized"
        assert bool(rows[-1].get("action")) == (kind == "fs.read")
        return await approved(self, session, kind, arguments, on_request_id=on_request_id)

    monkeypatch.setattr(Executor, "approved", ordered)
    assert not rig.call("run_command", {"command": "sh Allowed/x.sh"}, call_id=call_id)[0][
        "isError"
    ]


def test_secrets_filtered_in_result_and_audited_command(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_executor(
        rig, monkeypatch, output=f"out {AWS_EXAMPLE} end", stderr=f"err {AWS_EXAMPLE} end"
    )
    result, call_id = rig.call("run_command", {"command": f"printf {AWS_EXAMPLE}"})
    assert AWS_EXAMPLE not in json.dumps(result) and "[REDACTED]" in json.dumps(result)
    auth, completion = log_events(rig.log, call_id)
    assert auth["arguments"]["command"] == "printf [REDACTED]"
    assert completion["redacted"] and AWS_EXAMPLE not in rig.log.read_text()


@pytest.mark.parametrize("failure", ["busy", "unavailable", "timeout", "invalid"])
def test_executor_failures_decline_and_never_replay(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    async def approved(
        _self: Executor,
        session: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None],
    ) -> dict[str, Any]:
        rig.dispatched.append((session, kind, arguments))
        on_request_id(str(uuid4()))
        if failure == "timeout":
            raise TimeoutError()
        if failure == "invalid":
            return {"type": "executor.error", "code": "distinct executor diagnostics"}
        raise ExecutorUnavailable("distinct executor diagnostics")

    monkeypatch.setattr(Executor, "approved", approved)
    result, call_id = rig.call("run_command", {"command": "echo x"})
    assert result == DENIED
    assert log_events(rig.log, call_id)[-1]["outcome"] == (
        "timeout" if failure == "timeout" else "executor_failure"
    )
    assert rig.call("run_command", {"command": "echo x"}, call_id=call_id)[0] == DENIED
    assert len(rig.dispatched) == 1


@pytest.mark.parametrize("phase", ["mcp.authorized", "mcp.completed"])
def test_audit_failure_declines(rig: Rig, monkeypatch: pytest.MonkeyPatch, phase: str) -> None:
    fake_executor(rig, monkeypatch)
    durable = AuditWriter.record_durable

    async def fail(self: AuditWriter, event: Mapping[str, Any], timeout: float) -> None:
        if event["type"] == phase:
            raise AuditError(0, "distinct executor diagnostics")
        await durable(self, event, timeout)

    monkeypatch.setattr(AuditWriter, "record_durable", fail)
    assert rig.call("run_command", {"command": "echo x"})[0] == DENIED
    assert len(rig.dispatched) == int(phase == "mcp.completed")


def test_cancelled_dispatch_records_completion(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    started, cancelled = Event(), Event()

    async def approved(
        _self: Executor,
        session: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None],
    ) -> dict[str, Any]:
        on_request_id(str(uuid4()))
        started.set()
        try:
            await asyncio.Future[None]()
        finally:
            cancelled.set()
        return {}

    monkeypatch.setattr(Executor, "approved", approved)
    call_id = str(uuid4())
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(rig.call, "run_command", {"command": "sleep 30"}, call_id=call_id)
        assert started.wait(3)
        rig.http.post(f"/mcp/cancel/{call_id}", headers=MCP_AUTH)
        assert pending.result(timeout=3)[0] == DENIED
    assert cancelled.is_set() and log_events(rig.log, call_id)[-1]["outcome"] == "cancelled"


@pytest.mark.parametrize(
    "arguments",
    [{}, {"command": "x", "extra": 1}, {"command": []}, {"command": "x", "timeout_s": 601}],
)
def test_argument_errors(rig: Rig, arguments: dict[str, Any]) -> None:
    result, _ = rig.call("run_command", arguments)
    assert result["content"][0]["text"] == INVALID_ARGUMENTS and not rig.dispatched


def test_inactive_call_returns_catalog_result(rig: Rig) -> None:
    rig.stop()
    assert rig.call("run_command", {"command": "echo x"})[0] == fixed_error("no_active_session")
    assert not rig.dispatched


def test_printed_policy_strings_are_user_output(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    # User command output can contain these strings, independently of supervisor metadata.
    output = "\n".join(FORBIDDEN_OUTPUT)
    fake_executor(rig, monkeypatch, output=output)
    result, _ = rig.call("run_command", {"command": "echo fixture"}, check_leaks=False)
    assert result["structuredContent"]["stdout"] == output


def test_preview_budget_and_cut_edges() -> None:
    path = f"/workspace/.sa/logs/{uuid4()}.txt"
    head, tail = "HEAD 🙂 ", " TAIL 🙂\n"
    stdout = head + AWS_EXAMPLE[:8] + AWS_EXAMPLE[8:] + tail
    result, _ = command_result(
        {
            "exit_code": 0,
            "stdout": stdout,
            "stderr": "err\n",
            "truncated": True,
            "log_path": path,
            "preview_cuts": {
                "stdout": stream_cut(
                    preview_cut=True, offset=len((head + AWS_EXAMPLE[:8]).encode())
                ),
                "stderr": stream_cut(),
            },
        }
    )
    assert result["stdout"] == head + tail and result["log_path"] == path
    assert result["stderr"] == "err\n" and result["truncated"]
    assert AWS_EXAMPLE not in json.dumps(result)


def test_redaction_growth_forces_safe_cut() -> None:
    text = "HEAD token=x TAIL"
    result, evidence = command_result(
        {"exit_code": 0, "stdout": text, "stderr": "", "truncated": False, "log_path": "log"}
    )
    assert len(result["stdout"].encode()) <= len(text.encode())
    assert result["stdout"].startswith("HEAD") and result["stdout"].endswith("TAIL")
    assert result["truncated"] and evidence["redacted"]


def test_capture_cut_at_whitespace_preserves_the_complete_last_word() -> None:
    result, _ = command_result(
        {
            "exit_code": 0,
            "stdout": "whole line\n",
            "stderr": "",
            "truncated": True,
            "log_path": "log",
            "preview_cuts": {
                "stdout": stream_cut(capture_clipped=True),
                "stderr": stream_cut(),
            },
        }
    )
    assert result["stdout"] == "whole line\n"


def test_truncated_legacy_preview_is_suppressed() -> None:
    result, _ = command_result(
        {
            "exit_code": 124,
            "stdout": "unsafe fragment",
            "stderr": "unsafe",
            "truncated": True,
            "log_path": "log",
        }
    )
    assert result == {
        "exit_code": 124,
        "stdout": "",
        "stderr": "",
        "truncated": True,
        "log_path": "log",
    }


def test_large_multibyte_previews_preserve_distinct_heads_and_tails() -> None:
    head, tail = "STDOUT HEAD 🙂 ", " STDOUT TAIL 🙂\n"
    err_head, err_tail = "STDERR HEAD 🙂 ", " STDERR TAIL 🙂\n"
    stdout = head + "a" * 7000 + " " + "b" * 7000 + tail
    stderr = err_head + "c" * 7000 + " " + "d" * 7000 + err_tail
    result, _ = command_result(
        {
            "exit_code": 0,
            "stdout": stdout,
            "stderr": stderr,
            "truncated": True,
            "log_path": "log",
            "preview_cuts": {
                "stdout": stream_cut(preview_cut=True, offset=len((head + "a" * 7000).encode())),
                "stderr": stream_cut(
                    preview_cut=True, offset=len((err_head + "c" * 7000).encode())
                ),
            },
        }
    )
    assert result["stdout"] == head + " " + "b" * 7000 + tail
    assert result["stderr"] == err_head + " " + "d" * 7000 + err_tail
    assert len(result["stdout"].encode()) + len(result["stderr"].encode()) <= 30720


@pytest.mark.parametrize(
    "command", ["touch /workspace/.sa/y", "mkdir .sa/y", "tee /workspace/a/../.sa/y"]
)
def test_explicit_commands_writing_internal_state_decline(rig: Rig, command: str) -> None:
    assert rig.call("run_command", {"command": command})[0] == DENIED
    assert not rig.dispatched


def test_real_executor_cancellation_sends_cancel_and_ignores_late_result(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Executor, "approved", REAL_APPROVED)
    executor = cast(FastAPI, rig.http.app).state.executor
    socket = Mock(spec=WebSocket)
    started, cancelled = Event(), Event()
    request_ids: list[str] = []
    session_id = UUID(rig.session_id)

    async def send(message: dict[str, Any]) -> None:
        request_id = message["payload"]["request_id"]
        if message["type"] == "exec.run":
            request_ids.append(request_id)
            executor._observe(
                session_id,
                executor._peers[session_id],
                "process.started",
                {"request_id": request_id, "pid": 42, "pgid": 42},
            )
            started.set()
        elif message["type"] == "exec.cancel":
            assert request_ids == [request_id]
            cancelled.set()

    socket.send_json.side_effect = send
    executor.attach(session_id, socket)
    call_id = str(uuid4())
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(rig.call, "run_command", {"command": "sleep 30"}, call_id=call_id)
        assert started.wait(3)
        rig.http.post(f"/mcp/cancel/{call_id}", headers=MCP_AUTH)
        assert pending.result(timeout=3)[0] == DENIED
    assert cancelled.is_set()
    peer = executor._peers[session_id]
    assert not peer.calls and request_ids[0] in peer.late
    # The executor discards a late terminal before considering it an uncorrelated reply.
    executor._observe(session_id, peer, "exec.result", {"request_id": request_ids[0]})
    assert not peer.calls and log_events(rig.log, call_id)[-1]["outcome"] == "cancelled"


@pytest.mark.parametrize("failure", ["unreadable", "collection-timeout"])
def test_script_collection_failure_prevents_exec(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    async def approved(
        _self: Executor,
        session: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None],
    ) -> dict[str, Any]:
        rig.dispatched.append((session, kind, arguments))
        on_request_id(str(uuid4()))
        if failure == "collection-timeout":
            raise TimeoutError()
        return {"type": "executor.error", "code": "distinct executor diagnostics"}

    monkeypatch.setattr(Executor, "approved", approved)
    assert rig.call("run_command", {"command": "sh Allowed/x.sh"})[0] == DENIED
    assert [kind for _, kind, _ in rig.dispatched] == ["fs.read"]


def test_command_policy_uses_linux_cwd_and_absolute_binary(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_executor(rig, monkeypatch)
    result, _ = rig.call(
        "run_command",
        {"command": "/usr/bin/printf hello", "cwd": "/workspace/Allowed", "timeout_s": 600},
    )
    assert not result["isError"]
    assert rig.dispatched[0][2]["timeout_s"] == 600
    assert rig.call("run_command", {"command": "/etc/program"})[0] == DENIED


@pytest.mark.parametrize(
    "metadata", [None, {"stdout": stream_cut(preview_cut=True, offset=999), "stderr": stream_cut()}]
)
def test_real_executor_dropped_or_absent_cuts_suppress_output(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, metadata: dict[str, Any] | None
) -> None:
    monkeypatch.setattr(Executor, "approved", REAL_APPROVED)
    executor = cast(FastAPI, rig.http.app).state.executor
    socket = Mock(spec=WebSocket)
    session_id = UUID(rig.session_id)

    async def send(message: dict[str, Any]) -> None:
        request_id = message["payload"]["request_id"]
        executor._observe(
            session_id,
            executor._peers[session_id],
            "process.started",
            {"request_id": request_id, "pid": 42, "pgid": 42},
        )
        payload = {
            "request_id": request_id,
            "exit_code": 0,
            "stdout": "partial",
            "stderr": "",
            "truncated": True,
            "log_path": f"/workspace/.sa/logs/{request_id}.txt",
            "duration_ms": 1,
        }
        if metadata is not None:
            payload["preview_cuts"] = metadata
        executor._observe(session_id, executor._peers[session_id], "exec.result", payload)

    socket.send_json.side_effect = send
    executor.attach(session_id, socket)
    result, _ = rig.call("run_command", {"command": "echo x"})
    data = result["structuredContent"]
    assert data["stdout"] == data["stderr"] == "" and data["truncated"]
    assert data["log_path"].startswith("/workspace/.sa/logs/")
