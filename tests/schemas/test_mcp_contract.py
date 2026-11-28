"""Offline conformance fixtures for the Claude Desktop MCP tool contract."""

import json
from typing import Any

import pytest
from jsonschema import FormatChecker
from jsonschema.exceptions import ValidationError
from supervisor.mcp_contract import MCP_VALIDATOR

from infra.scripts.generate_mcp_types import CONTRACT, OUTPUT, generate
from supervisor import mcp_types

CATALOG = json.loads(CONTRACT.read_text(encoding="utf-8"))
TOOLS = {tool["name"]: tool for tool in CATALOG["tools"]}
START = "2026-11-27T12:00:00Z"
FIXTURES: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {
    "begin_task": ({"summary": "Update the README."}, {"recorded": True}),
    "session_info": (
        {},
        {
            "project_name": "demo",
            "image": "ubuntu-python",
            "policy_name": "Default",
            "started_at": START,
            "version": "1.2.3",
        },
    ),
    "run_command": (
        {"command": "pwd"},
        {"exit_code": 0, "stdout": "/workspace\n", "stderr": "", "truncated": False},
    ),
    "read_file": (
        {"path": "/host/README.md", "offset": 0, "limit": 10},
        {"content": "Café", "next_offset": 5, "eof": True},
    ),
    "write_file": ({"path": "/workspace/empty.txt", "content": ""}, {"bytes_written": 0}),
    "list_project": (
        {"path": "."},
        {"entries": [{"name": "src", "kind": "directory"}], "truncated": False},
    ),
    "open_project_file": (
        {"path": "README.md"},
        {
            "container_path": "/host/README.md",
            "content": "Hello",
            "version": "opaque-version",
            "size": 5,
            "binary": False,
            "truncated": False,
        },
    ),
    "propose_project_change": (
        {"path": "README.md", "content": "Updated", "version": "opaque-version"},
        {"version": "new-version", "lines_added": 1, "lines_removed": 1},
    ),
    "get_report_data": (
        {"code": "7F3K-92Q"},
        {
            "task_summaries": ["Review the README."],
            "actions": [{"at": START, "tool": "open_project_file", "decision": "declined"}],
            "file_changes": [],
            "network_hosts": [],
            "totals": {
                "actions": 1,
                "allowed": 0,
                "declined": 1,
                "files_changed": 0,
                "network_hosts": 0,
            },
            "truncated": False,
        },
    ),
}


def check(name: str, schema: str, value: dict[str, Any]) -> None:
    MCP_VALIDATOR(TOOLS[name][schema], format_checker=FormatChecker()).validate(value)


def test_contract_metadata_and_generated_types() -> None:
    assert CATALOG["contractVersion"] == mcp_types.CONTRACT_VERSION == 1
    assert (
        CATALOG["instructions"]
        == mcp_types.SERVER_INSTRUCTIONS
        == ("Call `begin_task` first. All work on the user's machine must use these tools.")
    )
    assert set(TOOLS) == set(FIXTURES)
    assert len(CATALOG["tools"]) == len(FIXTURES)
    assert OUTPUT.read_text(encoding="utf-8") == generate()


def test_fixed_errors() -> None:
    assert CATALOG["errors"] == {
        "declined": {"isError": True, "content": [{"type": "text", "text": "Request declined."}]},
        "no_active_session": {
            "isError": True,
            "content": [
                {
                    "type": "text",
                    "text": "No active session. Ask the user to start a session in the app.",
                }
            ],
        },
    }


@pytest.mark.parametrize("name", FIXTURES)
def test_tool_input_and_result_fixtures(name: str) -> None:
    arguments, result = FIXTURES[name]
    for key, data in (("inputSchema", arguments), ("outputSchema", result)):
        check(name, key, data)
        with pytest.raises(ValidationError):
            check(name, key, {**data, "rule_id": "private-rule"})


@pytest.mark.parametrize(
    "name,fields",
    [
        ("begin_task", {"summary": "x" * 1001}),
        ("run_command", {"cwd": "/workspace/../etc"}),
        ("run_command", {"cwd": "/workspace-other"}),
        ("run_command", {"cwd": "/workspace\n"}),
        ("run_command", {"timeout_s": 601}),
        ("run_command", {"timeout_s": 0}),
        ("read_file", {"path": "/workspace/.."}),
        ("read_file", {"path": "/etc/notes"}),
        ("read_file", {"limit": 262145}),
        ("read_file", {"offset": -1}),
        ("write_file", {"path": "/host/README.md"}),
        ("write_file", {"content": "é" * 524289}),
        ("write_file", {"content": "\ud800"}),
        ("list_project", {"path": "src/../docs"}),
        ("open_project_file", {"path": "C:/README.md"}),
        ("open_project_file", {"path": "//host/README.md"}),
        ("propose_project_change", {"from_workspace": "/workspace/README.md"}),
        ("get_report_data", {"code": "invalid"}),
    ],
)
def test_out_of_contract_arguments(name: str, fields: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        check(name, "inputSchema", {**FIXTURES[name][0], **fields})


def test_propose_requires_exactly_one_source() -> None:
    base = {"path": "README.md", "version": "opaque-version"}
    with pytest.raises(ValidationError):
        check("propose_project_change", "inputSchema", base)
    check("propose_project_change", "inputSchema", {**base, "content": ""})
    check(
        "propose_project_change",
        "inputSchema",
        {**base, "from_workspace": "/workspace/README.md"},
    )


def test_limits_defaults_and_truncated_command_output() -> None:
    assert TOOLS["run_command"]["inputSchema"]["properties"]["cwd"]["default"] == "/workspace"
    assert TOOLS["run_command"]["inputSchema"]["properties"]["timeout_s"]["default"] == 120
    check("run_command", "inputSchema", {"command": "pwd", "timeout_s": 600})
    check("read_file", "inputSchema", {"path": "/workspace/a", "limit": 262144})
    check("write_file", "inputSchema", {"path": "/workspace/a", "content": "é" * 524288})
    stderr = "x" * 14336
    result = {"exit_code": 0, "truncated": True, "stdout": "é" * 8192, "stderr": stderr}
    with pytest.raises(ValidationError):
        check("run_command", "outputSchema", result)
    result["log_path"] = "/workspace/.sa/logs/request.txt"
    check("run_command", "outputSchema", result)
    with pytest.raises(ValidationError):
        check("run_command", "outputSchema", {**result, "stderr": stderr + "x"})
