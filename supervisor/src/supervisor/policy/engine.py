"""Precompiled immutable rule sets with bounded, fail-closed evaluation."""

import fnmatch as token_glob
import ipaddress
import logging
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from heapq import merge
from types import MappingProxyType

from wcmatch import glob

from supervisor.egress_contract import GUEST_WORKSPACE

from .adapter import events_from_message
from .floor import FILE_READ_FLOOR
from .models import (
    CapabilityMatch,
    Decision,
    ExecMatch,
    HostToolMatch,
    NetworkMatch,
    PathMatch,
    PolicyEvent,
    Rule,
    SyscallMatch,
)
from .paths import Platform, normalize_path, within_roots

log = logging.getLogger("supervisor.policy")
_HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
)
_SYSCALL = re.compile(r"[a-z_][a-z0-9_]{0,127}")
_FILE_FLOOR = {
    rule.id: glob.compile(
        rule.match.glob, flags=glob.GLOBSTAR | glob.DOTGLOB | glob.FORCEUNIX | glob.IGNORECASE
    )
    for rule in FILE_READ_FLOOR
    if isinstance(rule.match, PathMatch)
}
Predicate = Callable[[PolicyEvent], bool]
Fallback = Callable[[PolicyEvent], Decision]


def fallback(event: PolicyEvent) -> Decision:
    """v1 has no judge. This hook can be replaced by a trusted v2 caller."""
    return Decision(allow=False, source="default", trace=("no_matching_rule",))


def _deny(reason: str) -> Decision:
    return Decision(allow=False, source="default", trace=(reason,))


def _host(value: str) -> str:
    value = value.casefold().removesuffix(".")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not _HOST.fullmatch(value):
            raise ValueError("Invalid host") from None
        return value


def _pattern(value: str, platform: Platform, *, path: bool = False) -> str:
    # No regex, expansions, negation, extglobs, braces or environment substitution.
    # Bound both pattern size and wildcard count before wcmatch compilation.
    if (
        len(value) > 256
        or sum(value.count(c) for c in "*?[") > 8
        or any(c in value for c in "{}!()|$`\x00")
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise ValueError("Unsupported glob")
    if path:
        if platform == "windows":
            value = value.replace("\\", "/").casefold()
        if (
            "\\" in value
            or value.startswith("~")
            or any(p in {".", ".."} for p in value.split("/"))
        ):
            raise ValueError("Patterns must use canonical paths")
        value = re.sub("/+", "/", value)
        parts = value.split("/")
        # wcmatch regexes can backtrack on ambiguous repetitions on a miss.
        if parts.count("**") > 1 or any(p != "**" and p.count("*") > 1 for p in parts):
            raise ValueError("Ambiguous repeated path wildcard")
    return value


def _literal(value: str) -> str:
    return "*" if glob.is_magic(value) else value


def _path_key(value: str) -> str:
    # Relative suffix globs (e.g. **/.env) must remain in the wildcard bucket.
    if not value.startswith("/") and not (len(value) > 2 and value[1:3] == ":/"):
        return "*"
    return _literal(value.lstrip("/").split("/")[0])


def _command_pattern(value: str, platform: Platform) -> str:
    return _pattern(value, platform, path=True)


def _argument_matcher(pattern: str, platform: Platform) -> Callable[[str], bool]:
    pattern = _pattern(pattern, platform)
    if not any(c in pattern for c in "*?["):
        return lambda value: value == pattern
    if pattern and not pattern.strip("*"):
        return lambda value: True
    # Python >=3.12 uses atomic groups between stars, bounding backtracking.
    matcher = re.compile(token_glob.translate(pattern))
    return lambda value: matcher.fullmatch(value) is not None


def _compile(rule: Rule, platform: Platform) -> tuple[tuple[str, ...], Predicate]:
    match = rule.match
    if isinstance(match, CapabilityMatch):
        return (match.name,), lambda event: event.capability == match.name
    flags = glob.GLOBSTAR | glob.DOTGLOB | glob.FORCEUNIX | glob.CASE
    if isinstance(match, ExecMatch | HostToolMatch):
        binary = _command_pattern(
            match.binary if isinstance(match, ExecMatch) else match.command, platform
        )
        command_matcher = (
            glob.compile(binary, flags=flags).match
            if glob.is_magic(binary)
            else lambda value: value == binary
        )
        argv_matchers = (
            None
            if match.argv is None
            else tuple(_argument_matcher(arg, platform) for arg in match.argv)
        )
        literal_argv = (
            match.argv
            if match.argv is not None
            and all(not any(c in arg for c in "*?[") for arg in match.argv)
            else None
        )

        def command_matches(event: PolicyEvent) -> bool:
            return command_matcher(event.command or "") and (
                argv_matchers is None
                or (literal_argv is not None and event.argv == literal_argv)
                or (
                    literal_argv is None
                    and len(event.argv) == len(argv_matchers)
                    and all(m(arg) for m, arg in zip(argv_matchers, event.argv, strict=True))
                )
            )

        return (_literal(binary),), command_matches
    if isinstance(match, PathMatch):
        pattern = _pattern(match.glob, platform, path=True)
        matcher = glob.compile(pattern, flags=flags)
        tail = pattern.rsplit("/", 1)[-1]
        suffix = "/" + tail if tail and not glob.is_magic(tail) else None
        return (
            (_path_key(pattern),),
            lambda event: (
                (suffix is None or (event.path or "").endswith(suffix))
                and matcher.match(event.path or "")
            ),
        )
    if isinstance(match, NetworkMatch):
        pattern = _pattern(match.host.casefold().removesuffix("."), platform)
        if not glob.is_magic(pattern):
            pattern = _host(pattern)
        host_matcher = _argument_matcher(pattern, platform)
        ports = frozenset(match.ports)
        return (
            (_literal(pattern),),
            lambda event: (
                event.protocol == match.protocol
                and event.port in ports
                and host_matcher(event.host or "")
            ),
        )
    assert isinstance(match, SyscallMatch)
    if any(not _SYSCALL.fullmatch(name) for name in match.names):
        raise ValueError("Syscall names must be literals")
    names = frozenset(match.names)
    return tuple(names), lambda event: event.syscall in names


@dataclass(frozen=True, slots=True)
class _Compiled:
    order: int
    rule: Rule
    matches: Predicate


@dataclass(frozen=True, slots=True)
class PolicySet:
    rules: tuple[Rule, ...] = ()
    permitted_roots: tuple[str, ...] = ()
    platform: Platform = "posix"
    fallback: Fallback = field(default=fallback, repr=False, compare=False)
    max_write_growth: int | None = 10
    _index: Mapping[tuple[str, str, str], tuple[_Compiled, ...]] = field(
        init=False, repr=False, compare=False
    )
    _file_floor_configured: bool = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.platform not in {"posix", "windows"}:
            raise ValueError("Unknown path platform")
        if len(self.rules) > 10000 or len(self.permitted_roots) > 256:
            raise ValueError("Policy exceeds size limit")
        rules = tuple(Rule.model_validate(rule) for rule in self.rules)
        if len({rule.id for rule in rules}) != len(rules):
            raise ValueError("Rule IDs must be unique")
        roots = tuple(normalize_path(root, self.platform) for root in self.permitted_roots)
        index: dict[tuple[str, str, str], list[_Compiled]] = {}
        for order, rule in enumerate(rules):
            if rule.id in _FILE_FLOOR:
                continue
            keys, predicate = _compile(rule, self.platform)
            compiled = _Compiled(order, rule, predicate)
            for key in keys:
                index.setdefault((rule.kind, rule.match.kind, key), []).append(compiled)
        object.__setattr__(self, "rules", rules)
        object.__setattr__(self, "permitted_roots", roots)
        object.__setattr__(
            self, "_file_floor_configured", any(rule.id in _FILE_FLOOR for rule in rules)
        )
        object.__setattr__(
            self, "_index", MappingProxyType({k: tuple(v) for k, v in index.items()})
        )

    def _canonical(self, event: PolicyEvent, *, proxy_guest_exec: bool = False) -> PolicyEvent:
        updates: dict[str, object] = {}
        # Managed egress runs the agent in a Linux guest even on a Windows host.
        guest_workspace = proxy_guest_exec and event.kind == "exec"
        cwd_platform = "posix" if guest_workspace else self.platform
        cwd = None
        if event.cwd is not None:
            cwd = normalize_path(event.cwd, cwd_platform)
            updates["cwd"] = cwd
        if event.path is not None:
            updates["path"] = normalize_path(event.path, self.platform, cwd)
        if event.command is not None:
            binary = event.command
            if "/" in binary or "\\" in binary or ":" in binary:
                binary = normalize_path(binary, self.platform, cwd)
                if not within_roots(binary, self.permitted_roots):
                    raise ValueError("Binary outside permitted roots")
            else:
                if any(c.isspace() or c in ";|&<>`$=*?[]" for c in binary):
                    raise ValueError("Expected a literal binary token")
                if self.platform == "windows":
                    binary = binary.casefold()
            updates["command"] = binary
        for name in ("cwd", "path"):
            path = updates.get(name)
            if not isinstance(path, str):
                continue
            if guest_workspace and name == "cwd":
                if not within_roots(path, (GUEST_WORKSPACE,)):
                    raise ValueError("Working directory outside guest workspace")
                if not self.permitted_roots:
                    continue
            if not within_roots(path, self.permitted_roots):
                raise ValueError("Path outside permitted roots")
        if event.host is not None:
            updates["host"] = _host(event.host)
        if event.syscall is not None and not _SYSCALL.fullmatch(event.syscall):
            raise ValueError("Invalid syscall")
        return event.model_copy(update=updates)

    def evaluate(self, event: object, *, proxy_guest_exec: bool = False) -> Decision:
        try:
            value = self._canonical(
                PolicyEvent.model_validate(event), proxy_guest_exec=proxy_guest_exec
            )
            kind_key = "path" if value.kind in {"file_read", "file_list"} else value.kind
            if kind_key in {"file_write", "file_delete"}:
                if ".git" in (value.path or "").casefold().split("/"):
                    return Decision(allow=False, source="rule", rule_id="floor.project-git")
                for rule_id, matcher in _FILE_FLOOR.items():
                    if matcher.match(value.path or ""):
                        return Decision(allow=False, source="rule", rule_id=rule_id)
            elif kind_key == "path" and (value.kind != "path" or self._file_floor_configured):
                for rule_id, matcher in _FILE_FLOOR.items():
                    if matcher.match(value.path or ""):
                        return Decision(allow=False, source="rule", rule_id=rule_id)
            key = {
                "exec": value.command,
                "host_tool": value.command,
                "path": _path_key(value.path or ""),
                "file_write": _path_key(value.path or ""),
                "file_delete": _path_key(value.path or ""),
                "network": value.host,
                "syscall": value.syscall,
                "capability": value.capability,
            }[kind_key]
            for kind in ("hard_deny", "allow"):
                exact = self._index.get((kind, kind_key, key or ""), ())
                wildcard = self._index.get((kind, kind_key, "*"), ())
                groups = [exact, wildcard]
                if kind == "hard_deny" and kind_key in {"file_write", "file_delete"}:
                    groups.extend(
                        self._index.get((kind, "path", token), ()) for token in (key or "", "*")
                    )
                candidates = merge(*groups, key=lambda item: item.order)
                for compiled in candidates:
                    if compiled.matches(value):
                        return Decision(
                            allow=kind == "allow",
                            source="rule",
                            rule_id=compiled.rule.id,
                            trace=(f"matched:{compiled.rule.id}",),
                        )
            result = Decision.model_validate(self.fallback(value))
            if result.source != "default" or result.rule_id is not None:
                raise ValueError("Fallback must return a default decision")
            return result
        except Exception as error:
            # Deliberately omit input, exception text and traceback: they can contain secrets.
            log.warning("policy_evaluation_failed error_type=%s", type(error).__name__)
            return _deny(f"evaluation_error:{type(error).__name__}")

    def evaluate_all(self, events: Iterable[object], *, proxy_guest_exec: bool = False) -> Decision:
        try:
            trace: list[str] = []
            count = 0
            default_used = False
            for count, event in enumerate(events, 1):
                if count > 1024:
                    raise ValueError("Too many events")
                decision = self.evaluate(event, proxy_guest_exec=proxy_guest_exec)
                trace.extend(decision.trace)
                default_used |= decision.source == "default"
                if not decision.allow:
                    return decision.model_copy(update={"trace": tuple(trace)})
            if count == 0:
                return _deny("empty_event_list")
            return Decision(
                allow=True, source="default" if default_used else "rule", trace=tuple(trace)
            )
        except Exception as error:
            log.warning("policy_batch_failed error_type=%s", type(error).__name__)
            return _deny(f"batch_error:{type(error).__name__}")

    def evaluate_message(self, message: Mapping[str, object]) -> Decision:
        try:
            events = events_from_message(message)
            return self.evaluate(events[0]) if len(events) == 1 else self.evaluate_all(events)
        except Exception as error:
            log.warning("policy_message_failed error_type=%s", type(error).__name__)
            return _deny(f"message_error:{type(error).__name__}")
