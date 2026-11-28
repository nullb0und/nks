"""Exercise the shipped MCP preset through production routes and the shared handler."""

import json
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any, cast
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.audit import verify
from supervisor.docker_mgr import DockerManager, RuntimeLaunch
from supervisor.executor import Executor
from supervisor.mcp_contract import INVALID_ARGUMENTS, fixed_error, tool_error
from supervisor.policy import PolicySnapshot, load_policy_file
from supervisor.policy.mcp import inspect_command
from supervisor.sessions import SessionManager
from test_api import AUTH, CONTROL_TOKEN
from test_mcp_write import DENIED, MCP_AUTH, Rig, log_events
from test_mcp_write import rig as rig

PRESETS = Path(__file__).resolve().parents[1] / "src/supervisor/presets"
NAME = "claude-desktop-default"
PRESET = PRESETS / f"{NAME}.yaml"
LOG = "/workspace/.sa/logs/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa.txt"
EXCLUDED = [
    "ls",
    "cat",
    "head",
    "tail",
    "wc",
    "grep",
    "cp",
    "mv",
    "touch",
    "mkdir",
    "sort",
    "uniq",
    "diff",
]
ALLOW_ROWS: list[tuple[str, dict[str, Any]]] = (
    [("run_command", {"command": command}) for command in ["echo hello", "pwd", "true", "false"]]
    + [
        ("run_command", {"command": f"{name} /workspace/demo"})
        for name in ["python", "python3", "bash", "sh", "node"]
    ]
    + [
        ("read_file", {"path": "/workspace/demo"}),
        ("write_file", {"path": "/workspace/demo", "content": "hello"}),
        ("begin_task", {"summary": "review task"}),
        ("session_info", {}),
        ("read_file", {"path": LOG}),
    ]
)
DENY_ROWS: list[tuple[str, dict[str, Any]]] = [
    ("run_command", {"command": command})
    for command in [
        *EXCLUDED,
        "perl x.pl",
        "ruby x.rb",
        "make",
        "npm run x",
        "npx x",
        "pip install x",
        "pip3 install x",
        "curl",
        "wget",
        "git status",
        "ssh",
        "scp",
        "docker",
        "sudo",
        "su",
        "find",
        "xargs",
        "env",
        "nohup",
        "eval true",
        "awk",
        "sed",
        "apt install x",
        "python -c pass",
        "rm -rf /",
        "setsid true",
        "echo x > /workspace/.sa/y",
        "echo-evil",
        "/tmp/echo",
        "python-evil /workspace/demo",
        "cat /workspace/.env",
        "cat ~/.ssh/id_rsa",
        "cp x /workspace/.sa/y",
        "mv x /workspace/.sa/y",
    ]
] + [
    ("read_file", {"path": "/workspace/.env"}),
    ("read_file", {"path": "/workspace/a/.env"}),
    ("read_file", {"path": "~/.ssh/id_rsa"}),
    ("read_file", {"path": "/workspace/.sa/other"}),
    ("read_file", {"path": "/outside/file"}),
    ("read_file", {"path": "/host/outside"}),
    ("write_file", {"path": "/outside/file", "content": "hello"}),
    ("write_file", {"path": "/host/outside", "content": "hello"}),
    ("write_file", {"path": "/workspace/.sa/y", "content": "hello"}),
]


def install_preset(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    loaded = load_policy_file(PRESET, permitted_roots=("/workspace",))
    app = cast(FastAPI, rig.http.app)
    app.state.policy_holders[UUID(rig.session_id)].swap(
        PolicySnapshot(loaded.policy_set, loaded.policy_hash, NAME, PRESET)
    )
    info = rig.manager.mcp_info(UUID(rig.session_id))
    rig.manager.bind_mcp_info(UUID(rig.session_id), info["project_name"], info["image"], NAME)
    rig.manager.start_mcp_info(UUID(rig.session_id), datetime.fromisoformat(info["started_at"]))

    async def approved(
        _self: Executor,
        sid: UUID,
        kind: str,
        arguments: dict[str, Any],
        *,
        on_request_id: Callable[[str], None],
    ) -> dict[str, Any]:
        rig.dispatched.append((sid, kind, arguments))
        op = str(uuid4())
        on_request_id(op)
        if kind == "fs.read":
            return {"type": "fs.read.result", "content": "hello", "next_offset": 5, "eof": True}
        if kind == "fs.write":
            return {"type": "fs.write.result", "bytes_written": len(arguments["content"].encode())}
        return {
            "type": "exec.result",
            "request_id": op,
            "exit_code": 0,
            "stdout": "hello",
            "stderr": "",
            "truncated": False,
            "log_path": f"/workspace/.sa/logs/{op}.txt",
        }

    monkeypatch.setattr(Executor, "approved", approved)


@pytest.mark.parametrize(
    "tool,arguments,allowed",
    [(t, a, True) for t, a in ALLOW_ROWS] + [(t, a, False) for t, a in DENY_ROWS],
)
def test_real_mcp_preset_decision_table(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, tool: str, arguments: dict[str, Any], allowed: bool
) -> None:
    install_preset(rig, monkeypatch)
    result, call_id = rig.call(tool, arguments, check_leaks=False)
    assert result["isError"] is not allowed
    if not allowed:
        # These spellings fail the existing catalog before policy evaluation.
        invalid_path = tool in {"read_file", "write_file"} and (
            not arguments["path"].startswith(("/workspace/", "/host/"))
            or (tool == "write_file" and arguments["path"].startswith("/host/"))
        )
        expected = tool_error(INVALID_ARGUMENTS) if invalid_path else DENIED
        assert result == expected and rig.dispatched == []
        assert rig.manager.task_history(UUID(rig.session_id)) == ()
    serialized = json.dumps(result)
    if tool == "session_info" and allowed:
        assert result["structuredContent"]["policy_name"] == NAME
    else:
        assert NAME not in serialized
    for rule in load_policy_file(PRESET).policy_set.rules:
        assert rule.id not in serialized
        if rule.note:
            assert rule.note not in serialized
    if "structuredContent" in result:
        assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    assert log_events(rig.log, call_id)
    assert verify(rig.log).valid


@pytest.mark.parametrize(
    "tool",
    [
        "begin_task",
        "session_info",
        "run_command",
        "read_file",
        "write_file",
        "list_project",
        "open_project_file",
        "propose_project_change",
        "get_report_data",
    ],
)
def test_every_tool_without_session_uses_catalog_before_argument_validation(
    rig: Rig, tool: str
) -> None:
    rig.stop()
    before = rig.manager.task_history(UUID(rig.session_id))
    result, call_id = rig.call(tool, {"unexpected": "unsubmitted secret value"})
    assert result == fixed_error("declined" if tool == "get_report_data" else "no_active_session")
    assert rig.dispatched == [] and rig.manager.task_history(UUID(rig.session_id)) == before
    (path,) = (rig.root / "mcp/sessions").glob("*/audit.jsonl")
    (event,) = log_events(path, call_id)
    assert event["outcome"] == (
        "report_declined" if tool == "get_report_data" else "inactive_session"
    )
    assert event["arguments"] == {}
    assert event["client"] == "other" and event["tool"] == tool
    assert "unsubmitted secret value" not in path.read_text()
    assert verify(path).valid


def test_path_arguments_are_not_file_events() -> None:
    for command in [
        "cat /workspace/.env",
        "head /workspace/a",
        "ls /workspace",
        "cp /workspace/a /workspace/b",
    ]:
        events = inspect_command(command, "/workspace").events
        assert events and all(e.kind == "exec" for e in events)


def test_preset_reasons_changelog_network_and_exact_names() -> None:
    text = PRESET.read_text()
    loaded = load_policy_file(PRESET)
    baseline = load_policy_file(PRESETS / "balanced.yaml")
    baseline_ids = {r.id for r in baseline.policy_set.rules}
    assert [r for r in loaded.policy_set.rules if r.id in baseline_ids] == list(
        baseline.policy_set.rules
    )
    assert "Baseline: balanced.yaml" in text and "# Date:" in text and "# Change log:" in text
    assert "SA-66" in text
    for rule in loaded.policy_set.rules:
        if rule.id not in baseline_ids:
            assert f"# change: {rule.id} " in text
            assert re.search(r"# reason: [^\n]+\n  - id: " + re.escape(rule.id) + r"\n", text)
    binaries = [
        r.match.binary
        for r in loaded.policy_set.rules
        if r.kind == "allow" and r.match.kind == "exec"
    ]
    assert binaries == ["echo", "pwd", "true", "false", "python", "python3", "bash", "sh", "node"]
    assert all(not any(c in binary for c in "*?[") for binary in binaries)


@pytest.mark.parametrize(
    "mcp,executor,explicit,expected",
    [
        (True, True, None, NAME),
        (True, True, "balanced", "balanced"),
        (False, True, None, "project-read"),
        (True, False, None, "project-read"),
        (False, False, None, "project-read"),
    ],
)
def test_default_selection_preserves_other_sessions(
    tmp_path: Path, mcp: bool, executor: bool, explicit: str | None, expected: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    manager = SessionManager()
    docker = Mock(spec=DockerManager)
    docker.state_dir = tmp_path / "state"
    docker.create.return_value = "test-container"
    docker.image_digest.return_value = "sha256:" + "1" * 64
    app = create_app(
        CONTROL_TOKEN,
        sessions=manager,
        docker_manager=docker,
        audit_root=tmp_path / "audit",
        mcp_token="mcp-test-token" if mcp else None,
        runtime_launch=RuntimeLaunch(tmp_path / "runtime", "ws://127.0.0.1", executor=executor),
    )
    with TestClient(app) as http:
        payload: dict[str, Any] = {"project_root": str(project)}
        if explicit:
            payload["policy_ref"] = explicit
        response = http.post("/sessions", headers=AUTH, json=payload)
        assert response.status_code == 201, response.text
        sid = response.json()["id"]
        assert app.state.policy_holders[UUID(sid)].get().source_name == expected
        if expected == NAME:
            assert http.post(f"/sessions/{sid}/start", headers=AUTH).status_code == 200
            result = http.post(
                "/mcp/tools/session_info",
                headers=MCP_AUTH,
                json={
                    "call_id": str(uuid4()),
                    "client": {"name": "other", "version": "1.0.0"},
                    "arguments": {},
                },
            ).json()
            assert result["structuredContent"]["policy_name"] == NAME


@pytest.mark.parametrize(
    "tool",
    [
        "begin_task",
        "session_info",
        "run_command",
        "read_file",
        "write_file",
        "list_project",
        "open_project_file",
        "propose_project_change",
        "get_report_data",
    ],
)
def test_every_tool_before_first_session_is_audited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tool: str
) -> None:
    manager = SessionManager()

    async def forbidden(*args: Any, **kwargs: Any) -> dict[str, Any]:
        pytest.fail("No-session call dispatched")

    monkeypatch.setattr(Executor, "approved", forbidden)
    call_id = str(uuid4())
    with TestClient(
        create_app(CONTROL_TOKEN, sessions=manager, audit_root=tmp_path, mcp_token="mcp-test-token")
    ) as http:
        result = http.post(
            f"/mcp/tools/{tool}",
            headers=MCP_AUTH,
            json={
                "call_id": call_id,
                "client": {"name": "other", "version": "1.0.0"},
                "arguments": {"unexpected": "submitted value"},
            },
        ).json()
        assert result == fixed_error(
            "declined" if tool == "get_report_data" else "no_active_session"
        )
        assert manager.active() is None
    (path,) = (tmp_path / "mcp/sessions").glob("*/audit.jsonl")
    (event,) = log_events(path, call_id)
    assert event["arguments"] == {} and event["tool"] == tool
    assert event["request_id"] == call_id and event["client"] == "other"
    assert event["outcome"] == (
        "report_declined" if tool == "get_report_data" else "inactive_session"
    )
    assert "submitted value" not in path.read_text()
    assert verify(path).valid
