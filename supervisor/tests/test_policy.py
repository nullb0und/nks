"""Table-driven and property-based safety contracts for the pure policy engine."""

import json
from collections.abc import Iterator
from dataclasses import FrozenInstanceError
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError
from supervisor.policy import (
    Decision,
    ExecMatch,
    HostToolMatch,
    NetworkMatch,
    PathMatch,
    PolicyEvent,
    PolicySet,
    Rule,
    SyscallMatch,
    event_from_message,
)
from supervisor.policy.paths import normalize_path


def rule(id: str, match: Any, kind: str = "allow") -> Rule:
    return Rule.model_validate({"id": id, "kind": kind, "match": match})


def exec_event(command: str = "git", argv: tuple[str, ...] = ("status",)) -> PolicyEvent:
    return PolicyEvent(kind="exec", command=command, argv=argv, cwd="/work")


def test_deny_precedence_and_first_match_order() -> None:
    allow = rule("allow", ExecMatch(binary="git"))
    deny = rule("deny", ExecMatch(binary="g*"), "hard_deny")
    for rules in ((allow, deny), (deny, allow)):
        result = PolicySet(rules, ("/work",)).evaluate(exec_event())
        assert not result.allow
        assert (result.source, result.rule_id) == ("rule", "deny")
    policy = PolicySet((deny, rule("exact", ExecMatch(binary="git"), "hard_deny")), ("/work",))
    assert policy.evaluate(exec_event()).rule_id == "deny"


def test_no_match_default_deny_and_internal_trace() -> None:
    decision = PolicySet().evaluate(PolicyEvent(kind="syscall", syscall="openat"))
    assert not decision.allow and decision.source == "default" and decision.rule_id is None
    assert decision.trace == ("no_matching_rule",)
    assert "trace" not in decision.model_dump()
    assert decision.to_verdict("request") == {"id": "request", "allow": False}


@pytest.mark.parametrize(
    ("pattern", "path", "allowed"),
    [
        ("/work/**", "/work/file.txt", True),
        ("/work/**", "/work/a/b/file.txt", True),
        ("/work/*", "/work/a/b", False),
        ("/work/**/.env", "/work/.env", True),
        ("**/.env", "/work/sub/.env", True),
        ("/work/**", "/work/.hidden/file", True),
        ("/work/file?.[ch]", "/work/file1.c", True),
        ("/work/file?.[ch]", "/work/file12.c", False),
        ("/work/**", "/work/../etc/passwd", False),
        ("/work/**", "/workshop/file", False),
        ("/work/**", "/work//a/./b", True),
        ("/work/**", "a/b", True),
        ("/work/**", "../../etc/passwd", False),
    ],
)
def test_path_globs(pattern: str, path: str, allowed: bool) -> None:
    policy = PolicySet((rule("path", PathMatch(glob=pattern)),), ("/work",))
    result = policy.evaluate(PolicyEvent(kind="path", path=path, cwd="/work"))
    assert result.allow is allowed


@pytest.mark.parametrize(
    "path",
    [
        "C:/Work/../Windows/secret",
        "C:work/file",
        "/work/file",
        "//server/share/file",
        "//?/C:/work/file",
        "//./C:/work/file",
        "C:/work/file:secret",
        "C:/work/file.",
        "C:/work/NUL.txt",
        "C:/work/COM1",
        "C:/work/PROGRA~1/file",
        "D:/work/file",
        "C:/work/file ",
        "C:/work/file?",
        "C:/work/file*",
        "C:/work/aux/file",
    ],
)
def test_windows_aliases_and_escapes_are_denied(path: str) -> None:
    policy = PolicySet((rule("all", PathMatch(glob="**")),), ("C:/work",), "windows")
    assert not policy.evaluate(PolicyEvent(kind="path", path=path)).allow


def test_windows_casefold_separators_and_relative_paths() -> None:
    policy = PolicySet((rule("path", PathMatch(glob="C:/WORK/**")),), ("c:/work",), "windows")
    assert policy.evaluate(PolicyEvent(kind="path", path="c:\\WoRk\\A\\file")).allow
    assert policy.evaluate(PolicyEvent(kind="path", path="FILE", cwd="C:/WORK")).allow
    binary = PolicySet(
        (rule("exec", ExecMatch(binary="C:/Tools/GIT.EXE", argv=("status",))),),
        ("C:/work", "C:/tools"),
        "windows",
    )
    event = PolicyEvent(kind="exec", command="c:\\TOOLS\\git.exe", argv=("status",), cwd="c:/work")
    assert binary.evaluate(event).allow


@pytest.mark.parametrize("path", ["relative", "~/.ssh/key", "/work\\../etc", "/work/\x00"])
def test_ambiguous_paths_are_denied(path: str) -> None:
    policy = PolicySet((rule("all", PathMatch(glob="**")),), ("/work",))
    assert not policy.evaluate({"kind": "path", "path": path}).allow


def test_absolute_binaries_and_cwd_must_stay_within_roots() -> None:
    policy = PolicySet((rule("all", ExecMatch(binary="/**")),), ("/work", "/usr/bin"))
    assert policy.evaluate(exec_event("/usr/bin/git")).allow
    assert policy.evaluate(exec_event("./git")).allow
    assert not policy.evaluate(exec_event("/etc/tool")).allow
    assert not policy.evaluate(exec_event().model_copy(update={"cwd": "/tmp"})).allow
    assert not PolicySet(policy.rules).evaluate(exec_event()).allow


@pytest.mark.parametrize(
    ("patterns", "args", "allowed"),
    [
        (("status",), ("status",), True),
        (("status",), ("status", "--short"), False),
        (("--file", "*.txt"), ("--file", "a.txt"), True),
        ((), (), True),
        ((), ("status",), False),
        (("",), ("",), True),
        (("*",), ("",), True),
        (("STATUS",), ("status",), False),
        ((r"C:\*.txt",), (r"C:\file.txt",), True),
    ],
)
def test_argv_patterns_are_per_token_and_exact_arity(
    patterns: tuple[str, ...], args: tuple[str, ...], allowed: bool
) -> None:
    policy = PolicySet((rule("exec", ExecMatch(binary="git", argv=patterns)),), ("/work",))
    assert policy.evaluate(exec_event(argv=args)).allow is allowed


def test_host_tool_is_separate_from_exec() -> None:
    policy = PolicySet((rule("exec", ExecMatch(binary="git")),), ("/work",))
    host = PolicyEvent(kind="host_tool", command="git", cwd="/work", argv=("status",))
    assert not policy.evaluate(host).allow
    policy = PolicySet((rule("host", HostToolMatch(command="git", argv=("status",))),), ("/work",))
    assert policy.evaluate(host).allow
    assert not policy.evaluate(exec_event()).allow


@pytest.mark.parametrize(
    ("host", "port", "protocol", "allowed"),
    [
        ("API.EXAMPLE.COM.", 443, "tcp", True),
        ("api.example.com", 80, "tcp", False),
        ("api.example.com", 443, "udp", False),
        ("evil-example.com", 443, "tcp", False),
        ("https://api.example.com", 443, "tcp", False),
        ("api.example.com:443", 443, "tcp", False),
        ("api.example.com/evil", 443, "tcp", False),
    ],
)
def test_network_all_fields(host: str, port: int, protocol: str, allowed: bool) -> None:
    policy = PolicySet(
        (rule("net", NetworkMatch(host="*.example.com", ports=(443,), protocol="tcp")),)
    )
    assert (
        policy.evaluate({"kind": "network", "host": host, "port": port, "protocol": protocol}).allow
        is allowed
    )


def test_exact_hosts_ipv6_and_syscall_index() -> None:
    policy = PolicySet(
        (rule("net", NetworkMatch(host="2001:db8::1", ports=(443,), protocol="tcp")),)
    )
    assert policy.evaluate(
        PolicyEvent(kind="network", host="2001:0db8::1", port=443, protocol="tcp")
    ).allow
    policy = PolicySet((rule("deny", SyscallMatch(names=("mount", "bpf")), "hard_deny"),))
    assert policy.evaluate(PolicyEvent(kind="syscall", syscall="bpf")).rule_id == "deny"
    assert not policy.evaluate(PolicyEvent(kind="syscall", syscall="openat")).allow
    assert not policy.evaluate(PolicyEvent(kind="syscall", syscall="mount()")).allow


@pytest.mark.parametrize("pattern", ["a" * 257, "*a" * 9, "{a,b}", "!(a)", "$HOME/*", "x\x00"])
def test_unsupported_patterns_fail_at_construction(pattern: str) -> None:
    with pytest.raises(ValueError):
        PolicySet((rule("bad", PathMatch(glob=pattern)),))


@pytest.mark.parametrize("pattern", ["/work/../etc/*", "./work/*", "~/work/*", "/work\\*"])
def test_noncanonical_patterns_fail_at_construction(pattern: str) -> None:
    with pytest.raises(ValueError):
        PolicySet((rule("bad", PathMatch(glob=pattern)),))


@pytest.mark.parametrize("pattern", ["/work/a*a*a*b", "/work/**/a/**/secret"])
def test_backtracking_path_patterns_are_rejected(pattern: str) -> None:
    with pytest.raises(ValueError, match="wildcard"):
        PolicySet((rule("bad", PathMatch(glob=pattern)),))


def test_repeated_argument_wildcards_use_atomic_translation() -> None:
    policy = PolicySet(
        (rule("exec", ExecMatch(binary="git", argv=("a*a*a*a*a*a*a*b",))),), ("/work",)
    )
    assert not policy.evaluate(exec_event(argv=("a" * 4096,))).allow
    assert policy.evaluate(exec_event(argv=("a" * 200 + "b",))).allow


def test_invalid_policy_and_deep_immutability() -> None:
    allow = rule("one", ExecMatch(binary="git"))
    with pytest.raises(ValueError, match="unique"):
        PolicySet((allow, allow))
    with pytest.raises(ValueError, match="platform"):
        PolicySet(platform="invalid")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        PolicySet((rule("bad", SyscallMatch(names=("mount*",))),))
    with pytest.raises(ValueError):
        PolicySet(permitted_roots=("relative",))
    policy = PolicySet((allow,), ("/work",))
    with pytest.raises(FrozenInstanceError):
        policy.rules = ()  # type: ignore[misc]
    assert isinstance(allow.match, ExecMatch)
    with pytest.raises(ValidationError):
        allow.match.binary = "rm"
    with pytest.raises(TypeError):
        policy._index[("allow", "exec", "git")] = ()  # type: ignore[index]
    assert policy.evaluate(exec_event()).allow


def test_fallback_errors_and_matcher_errors_fail_closed(caplog: pytest.LogCaptureFixture) -> None:
    def broken(event: PolicyEvent) -> Decision:
        raise RuntimeError("secret-value")

    policy = PolicySet(fallback=broken)
    event = PolicyEvent(kind="syscall", syscall="mount")
    assert not policy.evaluate(event).allow
    assert "RuntimeError" in caplog.text and "secret-value" not in caplog.text
    policy = PolicySet(fallback=lambda event: Decision(allow=True, source="override"))
    assert not policy.evaluate(event).allow
    policy = PolicySet(fallback=lambda event: Decision(allow=True, source="default"))
    assert policy.evaluate_all((event,)).allow
    # Exception in a compiled matcher, including future extensions, also denies.
    compiled = PolicySet((rule("exec", ExecMatch(binary="git")),), ("/work",))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            type(next(iter(compiled._index.values()))[0]), "matches", property(lambda self: 1 / 0)
        )
        assert not compiled.evaluate(exec_event()).allow


def test_evaluate_all_is_conjunctive_bounded_and_handles_broken_iterators() -> None:
    policy = PolicySet((rule("exec", ExecMatch(binary="git")),), ("/work",))
    assert policy.evaluate_all((exec_event(), exec_event())).allow
    assert not policy.evaluate_all((exec_event(), exec_event("rm"))).allow
    assert not policy.evaluate_all(()).allow
    assert not policy.evaluate_all([exec_event()] * 1025).allow

    def broken() -> Iterator[object]:
        yield exec_event()
        raise RuntimeError("broken iterator")

    assert not policy.evaluate_all(broken()).allow


@pytest.mark.parametrize(
    "event",
    [
        None,
        [],
        1,
        {"kind": "unknown"},
        {"kind": "exec"},
        {"kind": "syscall", "syscall": "mount", "extra": True},
        {"kind": "network", "host": "x", "port": True, "protocol": "tcp"},
        {"kind": "syscall", "syscall": "mount", "path": "/work"},
        {"kind": "exec", "command": "git", "cwd": "/work", "argv": ("a\x00",)},
    ],
)
def test_malformed_inputs_never_allow(event: object) -> None:
    assert not PolicySet().evaluate(event).allow


def message(kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {"schema_version": 1, "type": kind, "payload": payload}


@pytest.mark.parametrize(
    ("kind", "payload", "expected"),
    [
        ("exec.request", {"command": "git status", "cwd": "/work"}, "exec"),
        ("host.request", {"command": "git status", "cwd": "/work"}, "host_tool"),
        ("file.request", {"path": "/work/a"}, "path"),
        ("file.submit", {"path": "/work/a", "content": ""}, "path"),
        ("net.connect", {"host": "example.com", "port": 443, "protocol": "tcp"}, "network"),
    ],
)
def test_schema_message_adapter(kind: str, payload: dict[str, Any], expected: str) -> None:
    assert event_from_message(message(kind, payload)).kind == expected


@pytest.mark.parametrize(
    "payload",
    [
        {"command": "git status; rm -rf /", "cwd": "/work"},
        {"command": "git $(whoami)", "cwd": "/work"},
        {"command": "git status", "cwd": "/work", "script": "hidden"},
        {"command": "git 'unclosed", "cwd": "/work"},
        {"command": "ENV=bad git status", "cwd": "/work"},
        {"command": "", "cwd": "/work"},
        {"command": 3, "cwd": "/work"},
    ],
)
def test_shell_text_is_not_partially_authorized(payload: dict[str, Any]) -> None:
    policy = PolicySet((rule("all-git", ExecMatch(binary="git")),), ("/work",))
    assert not policy.evaluate_message(message("exec.request", payload)).allow


def test_adapter_unsupported_requests_and_secondary_accesses() -> None:
    policy = PolicySet()
    for value in [
        {"schema_version": True},
        {"schema_version": 2},
        message("exec.request", {}) | {"payload": []},
        message("model.request", {}),
        message("file.request", {"path": "/work/a", "destination": "/etc/a"}),
        message("net.connect", {"host": "x", "sni": "evil", "port": 443, "protocol": "tcp"}),
    ]:
        assert not policy.evaluate_message(value).allow  # type: ignore[arg-type]


@given(st.sampled_from(["mount", "bpf", "ptrace"]), st.booleans())
def test_property_matching_hard_deny_never_allows(name: str, reversed_order: bool) -> None:
    rules = (
        rule("allow", SyscallMatch(names=(name,))),
        rule("deny", SyscallMatch(names=(name,)), "hard_deny"),
    )
    policy = PolicySet(tuple(reversed(rules)) if reversed_order else rules)
    assert not policy.evaluate(PolicyEvent(kind="syscall", syscall=name)).allow


json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=80),
    lambda children: (
        st.lists(children, max_size=8) | st.dictionaries(st.text(max_size=20), children, max_size=8)
    ),
    max_leaves=30,
)


@settings(max_examples=250)
@given(json_values)
def test_property_random_input_never_raises(value: object) -> None:
    assert isinstance(PolicySet().evaluate(value), Decision)


@given(st.text(max_size=100))
def test_property_random_path_cannot_escape(path: str) -> None:
    policy = PolicySet((rule("all", PathMatch(glob="**")),), ("/work",))
    result = policy.evaluate({"kind": "path", "path": path, "cwd": "/work"})
    if result.allow:
        normalized = normalize_path(path, "posix", "/work")
        assert normalized == "/work" or normalized.startswith("/work/")


def test_json_models_and_bypassed_validation_are_rechecked() -> None:
    event = PolicyEvent.model_validate_json(
        json.dumps({"kind": "exec", "command": "git", "cwd": "/work", "argv": ["status"]})
    )
    policy = PolicySet((rule("git", ExecMatch(binary="git")),), ("/work",))
    assert policy.evaluate(event).allow
    assert not policy.evaluate(event.model_copy(update={"kind": "unknown"})).allow
    assert not policy.evaluate(PolicyEvent.model_construct(kind="exec")).allow


@pytest.mark.parametrize(
    "payload",
    [
        {"path": "/work/a"},
        {"path": "/work/a", "content": "", "patch": "diff"},
        {"path": "/work/a", "content": 3},
        {"path": "/work/a", "patch": ""},
        {"path": "/work/a", "content": "", "unknown": True},
    ],
)
def test_adapter_rejects_invalid_submission_payloads(payload: dict[str, Any]) -> None:
    policy = PolicySet((rule("path", PathMatch(glob="/work/**")),), ("/work",))
    assert not policy.evaluate_message(message("file.submit", payload)).allow


@pytest.mark.parametrize("metadata", [{"timeout_ms": True}, {"timeout_ms": 0}, {"task_context": 3}])
def test_adapter_rejects_invalid_command_metadata(metadata: dict[str, Any]) -> None:
    policy = PolicySet((rule("exec", ExecMatch(binary="git")),), ("/work",))
    assert not policy.evaluate_message(
        message("exec.request", {"command": "git", "cwd": "/work", **metadata})
    ).allow


@given(
    st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=32),
    st.lists(st.text(max_size=20), max_size=5).map(tuple),
    st.booleans(),
)
def test_property_arbitrary_exec_deny_beats_allow(
    binary: str, argv: tuple[str, ...], reverse: bool
) -> None:
    rules = (
        rule("allow", ExecMatch(binary=binary)),
        rule("deny", ExecMatch(binary=binary), "hard_deny"),
    )
    policy = PolicySet(tuple(reversed(rules)) if reverse else rules, ("/work",))
    assert not policy.evaluate(
        {"kind": "exec", "command": binary, "cwd": "/work", "argv": argv}
    ).allow


@given(
    st.sampled_from(["exec", "path", "network", "syscall", "host_tool", "unknown"]),
    st.dictionaries(
        st.sampled_from(["command", "cwd", "path", "host", "port", "protocol", "argv", "syscall"]),
        json_values,
        max_size=8,
    ),
)
def test_property_random_event_fields_never_raise(kind: str, fields: dict[str, Any]) -> None:
    assert isinstance(PolicySet().evaluate({"kind": kind, **fields}), Decision)


def test_size_limits_and_windows_path_validation() -> None:
    with pytest.raises(ValueError, match="size"):
        PolicySet(permitted_roots=("/work",) * 257)
    for value in ("", "a" * 4097, "1:/work/file", "C:/work/a\x7f"):
        with pytest.raises(ValueError):
            normalize_path(value, "windows")
    with pytest.raises(ValueError):
        normalize_path("file", "windows")
    policy = PolicySet((rule("exec", ExecMatch(binary="GIT")),), ("C:/work",), "windows")
    assert policy.evaluate(PolicyEvent(kind="exec", command="git", cwd="C:/work")).allow
    assert not policy.evaluate(exec_event("git status")).allow
