"""SA-64: explicit authorization, replay protection and allowlisted summaries."""

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.mcp_contract import fixed_error
from supervisor.reports import ReportCodes, summarize
from test_api import AUTH, CONTROL_TOKEN
from test_mcp_write import Rig
from test_mcp_write import rig as rig


def test_code_expiry_and_replacement(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr("supervisor.reports.monotonic", lambda: now[0])
    codes = ReportCodes()
    session = uuid4()
    first = codes.issue(session)
    assert len(first) == 8
    second = codes.issue(session)
    assert codes.consume(first) is None
    now[0] += 600
    assert codes.consume(second) is None
    third = codes.issue(session)
    assert codes.consume(third) == session
    assert codes.consume(third) is None


def test_stopped_report_replay_and_local_storage(rig: Rig) -> None:
    url = f"/session/{rig.session_id}"
    assert rig.http.post(url + "/report-code", headers=AUTH).status_code == 409
    assert rig.http.get(url + "/report", headers=AUTH).status_code == 409
    rig.call("begin_task", {"summary": "Review documentation"})
    rig.call("run_command", {"command": "rm -rf /workspace/nope"})
    rig.stop()
    assert rig.http.post(url + "/report-code").status_code == 401
    response = rig.http.post(url + "/report-code", headers=AUTH)
    assert response.status_code == 200
    code = response.json()["code"]
    assert code in response.json()["prompt"]
    assert response.headers["cache-control"] == "no-store"
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: rig.call("get_report_data", {"code": code})[0], range(2)))
    assert sum(not r["isError"] for r in results) == 1
    data = next(r["structuredContent"] for r in results if not r["isError"])
    assert data["task_summaries"] == ["Review documentation"]
    assert any(a["decision"] == "declined" for a in data["actions"])
    assert "rule_id" not in json.dumps(data)
    assert rig.call("get_report_data", {"code": "AAAA-AAA"})[0] == fixed_error("declined")
    assert rig.call("get_report_data", {"code": "bad"})[0] == fixed_error("declined")
    assert code not in rig.log.read_text()
    assert (
        rig.http.post(url + "/report", headers=AUTH, json={"text": "# Claude report"}).status_code
        == 204
    )
    assert rig.http.get(url + "/report", headers=AUTH).json()["report"] == "# Claude report"
    with TestClient(create_app(CONTROL_TOKEN, audit_root=rig.root)) as restarted:
        saved = restarted.get(url + "/report", headers=AUTH)
        assert saved.status_code == 200
        assert saved.json()["report"] == "# Claude report"


def test_redacted_projection_and_totals() -> None:
    events = [
        {"type": "mcp.authorized", "tool": "run_command", "decision": "allowed"},
        {
            "type": "mcp.completed",
            "tool": "begin_task",
            "decision": "allowed",
            "task_context": {"summary": "Review private-rule token=supersecret"},
        },
        {
            "type": "mcp.completed",
            "tool": "run_command",
            "decision": "declined",
            "rule_id": "private-rule",
            "reason": "private policy text",
            "arguments": {"command": "python -c 'print(\"private file contents\")'"},
            "stdout": "private file contents",
        },
        {
            "type": "mcp.completed",
            "tool": "propose_project_change",
            "decision": "allowed",
            "payload": {"path": "src/main.py", "added": 3, "removed": 1, "diff": "private diff"},
        },
        {
            "type": "policy.verdict",
            "request_type": "net.connect",
            "allow": True,
            "payload": {"host": "Example.org", "url": "https://user:password@example.org/secret"},
        },
    ]

    async def page(_session: Any, cursor: int) -> dict[str, Any]:
        rows = [{"seq": i, "ts": "2026-11-29T10:00:00Z", "event": e} for i, e in enumerate(events)]
        return {"events": rows[cursor + 1 : cursor + 3], "has_more": cursor + 3 < len(rows)}

    data = asyncio.run(summarize(uuid4(), page))
    serialized = json.dumps(data)
    for private in [
        "supersecret",
        "private-rule",
        "private policy text",
        "private file contents",
        "private diff",
    ]:
        assert private not in serialized
    assert data["totals"]["actions"] == 4
    assert data["actions"][1]["command"] == "python"
    assert data["file_changes"] == [{"path": "src/main.py", "lines_added": 3, "lines_removed": 1}]
    assert data["network_hosts"] == ["example.org"]


def test_project_verdicts_are_superseded_only_by_their_matching_completion() -> None:
    request_id = str(uuid4())
    incomplete_id = str(uuid4())
    events = [
        {
            "type": "policy.verdict",
            "tool": "propose_project_change",
            "request_id": request_id,
            "allow": True,
            "decision": "allowed",
            "payload": {"path": "file.txt", "added": 2, "removed": 1},
        },
        {
            "type": "policy.verdict",
            "tool": "propose_project_change",
            "request_id": incomplete_id,
            "allow": True,
            "decision": "allowed",
            "payload": {"path": "incomplete.txt", "added": 1, "removed": 0},
        },
        {
            "type": "policy.verdict",
            "request_type": "file.submit",
            "request_id": request_id,
            "allow": True,
            "payload": {"path": "legacy.txt", "added": 1, "removed": 0},
        },
        {
            "type": "mcp.completed",
            "tool": "propose_project_change",
            "request_id": request_id,
            "allow": True,
            "decision": "allowed",
            "payload": {"path": "file.txt", "added": 2, "removed": 1},
        },
    ]

    async def page(_session: Any, cursor: int) -> dict[str, Any]:
        rows = [
            {"seq": i, "ts": "2026-11-29T10:00:00Z", "event": event}
            for i, event in enumerate(events)
        ]
        return {"events": rows[cursor + 1 : cursor + 3], "has_more": cursor + 3 < len(rows)}

    summary = asyncio.run(summarize(uuid4(), page))
    assert summary["totals"]["actions"] == 3
    assert summary["totals"]["allowed"] == 3 and summary["totals"]["declined"] == 0
    assert summary["by_tool"] == {"propose_project_change": 2, "file.submit": 1}
    assert summary["file_changes"] == [
        {"path": "incomplete.txt", "lines_added": 1, "lines_removed": 0},
        {"path": "legacy.txt", "lines_added": 1, "lines_removed": 0},
        {"path": "file.txt", "lines_added": 2, "lines_removed": 1},
    ]


def test_declined_completion_overrides_an_allowed_project_verdict() -> None:
    request_id = str(uuid4())
    events = [
        {
            "type": "policy.verdict",
            "tool": "open_project_file",
            "request_id": request_id,
            "allow": True,
            "decision": "allowed",
            "payload": {"path": "file.txt"},
        },
        {
            "type": "file.read_failed",
            "tool": "open_project_file",
            "request_id": request_id,
            "allow": False,
            "decision": "declined",
            "payload": {"path": "file.txt", "reason": "copy_failed"},
        },
        {
            "type": "mcp.completed",
            "tool": "open_project_file",
            "request_id": request_id,
            "allow": False,
            "decision": "declined",
            "payload": {"path": "file.txt"},
        },
    ]

    async def page(_session: Any, _cursor: int) -> dict[str, Any]:
        return {
            "events": [
                {"seq": i, "ts": "2026-11-29T10:00:00Z", "event": event}
                for i, event in enumerate(events)
            ],
            "has_more": False,
        }

    summary = asyncio.run(summarize(uuid4(), page))
    assert summary["totals"]["actions"] == summary["totals"]["declined"] == 1
    assert summary["totals"]["allowed"] == 0 and summary["file_changes"] == []


def test_report_symlink_rejected(rig: Rig, tmp_path: Path) -> None:
    rig.stop()
    target = tmp_path / "outside-report"
    target.write_text("private")
    path = rig.log.parent / "report.txt"
    try:
        path.symlink_to(target)
    except OSError:
        pytest.skip("symlink unavailable")
    response = rig.http.get(f"/session/{rig.session_id}/report", headers=AUTH)
    assert response.status_code == 503


def test_audit_corruption_prevents_disclosure(rig: Rig) -> None:
    rig.stop()
    path = f"/session/{rig.session_id}/report-code"
    data = rig.log.read_text()
    rig.log.write_text(data.replace("session.header", "session.tamper", 1))
    assert rig.http.post(path, headers=AUTH).status_code == 503


def test_nonterminal_states_cannot_issue_codes(rig: Rig) -> None:
    url = f"/session/{rig.session_id}/report-code"
    assert rig.http.post(f"/sessions/{rig.session_id}/pause", headers=AUTH).status_code == 200
    assert rig.http.post(url, headers=AUTH).status_code == 409
    rig.stop()
    created = rig.http.post("/sessions", headers=AUTH).json()
    assert rig.http.post(f"/session/{created['id']}/report-code", headers=AUTH).status_code == 409
