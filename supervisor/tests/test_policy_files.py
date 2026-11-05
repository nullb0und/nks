from __future__ import annotations

import json
from pathlib import Path

import pytest
from supervisor.policy import (
    FLOOR_RULES,
    PolicyEvent,
    PolicyFileError,
    load_policy_file,
    policy_file_schema,
)
from supervisor.policy.file_schema import write_json_schema
from supervisor.policy.floor import FLOOR_VERSION
from supervisor.policy.loader import MAX_FILE_SIZE

MINIMAL = (
    "version: 1\npreset: balanced\nhard_deny: []\nallow: []\n"
    "host_tools:\n  default: deny\n  allow: []\ndefault: deny\n"
)


def save(tmp_path: Path, content: str | bytes) -> Path:
    path = tmp_path / "policy.yaml"
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    return path


def invalid(tmp_path: Path, content: str, message: str, line: int, column: int) -> None:
    with pytest.raises(PolicyFileError) as caught:
        load_policy_file(save(tmp_path, content))
    assert any(
        d.message.find(message) >= 0 and d.line == line and d.column == column
        for d in caught.value.diagnostics
    )


def test_valid_minimal_and_full(tmp_path: Path) -> None:
    minimal = load_policy_file(save(tmp_path, MINIMAL))
    assert len(minimal.policy_set.rules) == len(FLOOR_RULES)
    full = """version: 1
preset: strict
hard_deny:
  - id: no-rm
    note: keep files safe
    match: {kind: exec, binary: rm, argv: ["-rf", "*"]}
allow:
  - id: list-files
    match: {kind: exec, binary: ls}
host_tools:
  default: deny
  allow:
    - id: git-status
      match: {kind: host_tool, command: git, argv: [status]}
default: deny
"""
    result = load_policy_file(save(tmp_path, full))
    assert result.policy_set.rules[-3].id == "no-rm"
    assert result.policy_set.rules[-1].id == "git-status"


@pytest.mark.parametrize(
    ("content", "message", "line", "column"),
    [
        (MINIMAL.rstrip() + "\nextra: true\n", "Extra inputs are not permitted", 9, 1),
        (MINIMAL.replace("version: 1", "version: nope"), "Input should be 1", 1, 10),
        (
            MINIMAL.replace("balanced", "unknown"),
            "Input should be 'strict', 'balanced' or 'permissive'",
            2,
            9,
        ),
        (MINIMAL.replace("\ndefault: deny", "\ndefault: judge"), "Only 'deny' is supported", 8, 10),
        (MINIMAL.replace("  default: deny", "  default: judge"), "Only 'deny' is supported", 6, 12),
        (
            MINIMAL.replace("\ndefault: deny", "\ndefault: [deny]"),
            "Only 'deny' is supported",
            8,
            10,
        ),
        (
            MINIMAL.replace(
                "allow: []", "allow:\n  - id: bad\n    match: {kind: exec, exec_glob: ['*']}", 1
            ),
            "Field required",
            6,
            12,
        ),
        (
            MINIMAL.replace(
                "allow: []", "allow:\n  - id: Bad_ID\n    match: {kind: exec, binary: ls}", 1
            ),
            "String should match pattern",
            5,
            9,
        ),
        (
            MINIMAL.replace(
                "allow: []", "allow:\n  - id: floor.custom\n    match: {kind: exec, binary: ls}", 1
            ),
            "reserved prefix 'floor.'",
            5,
            9,
        ),
        (
            MINIMAL.replace(
                "allow: []",
                "allow:\n  - id: same\n    match: {kind: exec, binary: ls}\n"
                "  - id: same\n    match: {kind: exec, binary: cat}",
                1,
            ),
            "Duplicate rule id: same",
            7,
            9,
        ),
        ("version: [\n", "expected the node content", 2, 1),
        (
            MINIMAL.replace("preset: balanced", "preset: !foo balanced"),
            "Explicit YAML tags are forbidden",
            2,
            9,
        ),
        (
            MINIMAL.replace("preset: balanced", "preset: &p balanced"),
            "YAML anchors and aliases are forbidden",
            2,
            9,
        ),
        (
            MINIMAL.replace("preset: balanced", "preset: balanced\npreset: strict"),
            "Duplicate YAML key",
            3,
            1,
        ),
    ],
)
def test_invalid_diagnostics(
    tmp_path: Path, content: str, message: str, line: int, column: int
) -> None:
    invalid(tmp_path, content, message, line, column)


def test_alias_invalid_utf8_and_oversize(tmp_path: Path) -> None:
    alias = MINIMAL.replace(
        "preset: balanced", "preset: &x balanced\nhost_tools:\n  default: deny\n  allow: *x"
    )
    with pytest.raises(PolicyFileError, match="anchors and aliases"):
        load_policy_file(save(tmp_path, alias))
    with pytest.raises(PolicyFileError) as bad_encoding:
        load_policy_file(save(tmp_path, b"\xff"))
    assert "Invalid UTF-8" in bad_encoding.value.diagnostics[0].message
    assert (bad_encoding.value.diagnostics[0].line, bad_encoding.value.diagnostics[0].column) == (
        1,
        1,
    )
    with pytest.raises(PolicyFileError) as oversized:
        load_policy_file(save(tmp_path, b" " * (MAX_FILE_SIZE + 1)))
    assert "exceeds 1 MiB" in oversized.value.diagnostics[0].message
    assert (oversized.value.diagnostics[0].line, oversized.value.diagnostics[0].column) == (1, 1)


def test_bom_crlf_and_canonical_hash(tmp_path: Path) -> None:
    a = load_policy_file(save(tmp_path, MINIMAL))
    b = load_policy_file(save(tmp_path, b"\xef\xbb\xbf" + MINIMAL.replace("\n", "\r\n").encode()))
    assert a.policy_hash == b.policy_hash
    changed_order = MINIMAL.replace("version: 1\npreset: balanced", "preset: balanced\nversion: 1")
    assert load_policy_file(save(tmp_path, changed_order)).policy_hash == a.policy_hash
    changed = MINIMAL.replace("preset: balanced", "preset: strict")
    assert load_policy_file(save(tmp_path, changed)).policy_hash != a.policy_hash
    with_rule = MINIMAL.replace(
        "allow: []", "allow:\n  - id: cmd\n    match: {kind: exec, binary: ls}", 1
    )
    without_rule = load_policy_file(save(tmp_path, MINIMAL)).policy_hash
    with_rule_hash = load_policy_file(save(tmp_path, with_rule)).policy_hash
    assert with_rule_hash != without_rule


def test_floor_version_changes_hash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = save(tmp_path, MINIMAL)
    first = load_policy_file(path).policy_hash
    monkeypatch.setattr("supervisor.policy.loader.FLOOR_VERSION", FLOOR_VERSION + 1)
    assert load_policy_file(path).policy_hash != first


def test_floor_is_non_removable_and_precedes_allow(tmp_path: Path) -> None:
    content = MINIMAL.replace(
        "allow: []",
        "allow:\n  - id: allow-docker\n    match: {kind: path, glob: /var/run/docker.sock}",
        1,
    )
    result = load_policy_file(save(tmp_path, content), permitted_roots=("/",))
    assert all(rule.id.startswith("floor.") for rule in result.policy_set.rules[: len(FLOOR_RULES)])
    decision = result.policy_set.evaluate(PolicyEvent(kind="path", path="/var/run/docker.sock"))
    assert decision.allow is False
    assert decision.rule_id == "floor.docker-var-run"


def test_warnings_and_conservative_near_miss(tmp_path: Path) -> None:
    content = """version: 1
preset: balanced
hard_deny: []
allow:
  - id: any-exec
    match: {kind: exec, binary: "**"}
  - id: root-path
    match: {kind: path, glob: /**}
  - id: docker-shadow
    match: {kind: path, glob: /var/run/docker.sock}
  - id: nearby
    match: {kind: path, glob: /var/run/docker.sockx}
host_tools: {default: deny, allow: []}
default: deny
"""
    warnings = load_policy_file(save(tmp_path, content)).warnings
    messages = [warning.message for warning in warnings]
    assert any("exec pattern" in message for message in messages)
    assert any("filesystem root" in message for message in messages)
    assert any("shadowed" in message for message in messages)
    assert not any("nearby" in str(warning) for warning in warnings)


def test_schema_export_matches_committed_file(tmp_path: Path) -> None:
    schema_path = Path(__file__).parents[1] / "schemas" / "policy-file.schema.json"
    assert json.loads(schema_path.read_text(encoding="utf-8")) == policy_file_schema()
    fresh_path = tmp_path / "fresh.schema.json"
    write_json_schema(fresh_path)
    assert json.loads(fresh_path.read_text(encoding="utf-8")) == json.loads(
        schema_path.read_text(encoding="utf-8")
    )
