"""SA-20 fixtures and fail-closed behavior at the policy boundary."""

from dataclasses import fields
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st
from supervisor.policy import ExecMatch, PolicySet, Rule
from supervisor.policy.normalizer import ParseResult, Unparseable, normalize_command

_CASES = yaml.safe_load(
    (Path(__file__).parent / "fixtures" / "command_normalizer.yaml").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", _CASES, ids=lambda case: repr(case["input"])[:72])
def test_command_fixture(case: dict[str, Any]) -> None:
    result = normalize_command(case["input"])
    if case.get("deny"):
        assert isinstance(result, Unparseable)
        return
    assert isinstance(result, ParseResult)
    assert [list(item.argv) for item in result.commands] == case["commands"]
    assert {field.name for field in fields(result) if getattr(result, field.name) is True} == set(
        case["flags"]
    )
    if "redirects" in case:
        assert [
            [[redirect.operator, redirect.target, redirect.heredoc] for redirect in item.redirects]
            for item in result.commands
        ] == case["redirects"]
    if "assignments" in case:
        assert [[list(pair) for pair in item.env_assignments] for item in result.commands] == case[
            "assignments"
        ]
    for field in ("background", "inline_code"):
        if field in case:
            assert [getattr(item, field) for item in result.commands] == case[field]
    size = len(case["input"].encode())
    assert all(0 <= start < end <= size for start, end in (c.span for c in result.commands))


@settings(max_examples=500)
@given(st.text(alphabet=st.characters(), max_size=2048))
def test_arbitrary_text_returns_a_result(source: str) -> None:
    assert isinstance(normalize_command(source), (ParseResult, Unparseable))


@pytest.mark.parametrize("source", ["{\U000e875eT", r"bash -c $'\u0100'"])
def test_native_scanner_range_is_checked_before_parsing(source: str) -> None:
    assert normalize_command(source) == Unparseable("character outside native scanner range")


def test_limits_and_guest_path_resolution() -> None:
    assert isinstance(normalize_command("a" * 65537), Unparseable)
    assert isinstance(normalize_command("é" * 32769), Unparseable)
    assert isinstance(normalize_command("echo test", shell="cmd"), Unparseable)
    assert isinstance(normalize_command("missing", binaries={"git": "/usr/bin/git"}), Unparseable)
    result = normalize_command("git status", binaries={"git": "/usr/bin/git"})
    assert isinstance(result, ParseResult)
    assert result.commands[0].argv == ("/usr/bin/git", "status")


@pytest.mark.parametrize(
    ("command", "allowed"),
    [
        ("git status; id", True),
        ("git status && id", True),
        ('git status; r""m -rf /', False),
        ("git status; unknown", False),
        ("git status > /etc/passwd", False),
        ("git status; cd /; id", False),
        ("git status; echo $(rm -rf /)", False),
        ("git status; python -c 'print(1)'", False),
        ("git status; env -S 'rm -rf /'", False),
        ("git status; time rm -rf /", False),
        ("git status; r\\\nm -rf /", False),
        ("nice -n 5 git status", True),
        ("nice -n 5 unknown", False),
        ("nice -n 5 rm -rf /", False),
        ("git status; find / -exec rm {} +", False),
    ],
)
def test_policy_checks_the_entire_request(command: str, allowed: bool) -> None:
    policy = PolicySet(
        rules=(
            Rule(id="git", kind="allow", match=ExecMatch(binary="git")),
            Rule(id="id", kind="allow", match=ExecMatch(binary="id")),
            Rule(id="rm", kind="allow", match=ExecMatch(binary="rm")),
            Rule(id="rm-deny", kind="hard_deny", match=ExecMatch(binary="rm")),
            Rule(id="python", kind="allow", match=ExecMatch(binary="python")),
            Rule(id="env", kind="allow", match=ExecMatch(binary="env")),
            Rule(id="time", kind="allow", match=ExecMatch(binary="time")),
            Rule(id="nice", kind="allow", match=ExecMatch(binary="nice")),
            Rule(id="find", kind="allow", match=ExecMatch(binary="find")),
        ),
        permitted_roots=("/work",),
    )
    result = policy.evaluate_message(
        {
            "schema_version": 1,
            "type": "exec.request",
            "payload": {"cwd": "/work", "command": command},
        }
    )
    assert result.allow is allowed
