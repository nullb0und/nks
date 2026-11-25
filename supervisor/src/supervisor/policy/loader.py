"""Load strict YAML policy files and produce an immutable SA-13 snapshot."""

from __future__ import annotations

import hashlib
import re
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast

import rfc8785
from pydantic import ValidationError
from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.constructor import DuplicateKeyError
from ruamel.yaml.error import YAMLError
from wcmatch import glob

from .engine import PolicySet
from .file_schema import FileRule, PolicyFile
from .floor import FLOOR_RULES, FLOOR_VERSION
from .models import ExecMatch, PathMatch, Rule
from .paths import Platform

MAX_FILE_SIZE = 1_048_576
Severity = Literal["error", "warning"]
_CORE_TAGS = {
    "tag:yaml.org,2002:null",
    "tag:yaml.org,2002:bool",
    "tag:yaml.org,2002:str",
    "tag:yaml.org,2002:int",
    "tag:yaml.org,2002:float",
    "tag:yaml.org,2002:seq",
    "tag:yaml.org,2002:map",
}


@dataclass(frozen=True)
class Diagnostic:
    file: str
    line: int
    column: int
    message: str
    severity: Severity


class PolicyFileError(ValueError):
    def __init__(self, diagnostics: list[Diagnostic]):
        self.diagnostics = diagnostics
        super().__init__("; ".join(item.message for item in diagnostics))


@dataclass(frozen=True)
class LoadResult:
    policy_set: PolicySet
    policy_hash: str
    warnings: tuple[Diagnostic, ...]


def _node_position(
    node: object, loc: tuple[object, ...] = (), *, key_position: bool = False
) -> tuple[int, int]:
    current = node
    parent = None
    part = None
    for index, part in enumerate(loc):
        parent = current
        if key_position and index == len(loc) - 1 and isinstance(current, CommentedMap):
            with suppress(KeyError, TypeError):
                line, col = current.lc.key(part)
                return line + 1, col + 1
        if isinstance(current, (CommentedMap, dict)):
            if part not in current:
                if isinstance(current, CommentedMap):
                    try:
                        line, col = current.lc.key(part)
                        return line + 1, col + 1
                    except (KeyError, TypeError):
                        pass
                break
            current = current[part]
        elif (
            isinstance(current, (CommentedSeq, list))
            and isinstance(part, int)
            and part < len(current)
        ):
            current = current[part]
        else:
            break
        if current is None:
            break
    mark = getattr(current, "lc", None)
    line = col = None
    if mark is not None:
        line, col = getattr(mark, "line", None), getattr(mark, "col", None)
    if (line is None or col is None) and isinstance(parent, CommentedMap):
        with suppress(KeyError, TypeError):
            line, col = parent.lc.value(part)
    if (line is None or col is None) and isinstance(parent, CommentedSeq) and isinstance(part, int):
        with suppress(KeyError, TypeError):
            line, col = parent.lc.item(part)
    if line is None or col is None:
        fallback = getattr(node, "lc", None)
        line, col = getattr(fallback, "line", 0), getattr(fallback, "col", 0)
    return line + 1, col + 1


def _walk_yaml(
    value: object, file: str, diagnostics: list[Diagnostic], path: tuple[object, ...] = ()
) -> None:
    if isinstance(value, (CommentedMap, CommentedSeq)):
        if getattr(value, "anchor", None) is not None and getattr(value.anchor, "value", None):
            diagnostics.append(
                Diagnostic(file, *_node_position(value), "YAML anchors are forbidden", "error")
            )
        if isinstance(value, CommentedMap):
            for key, item in value.items():
                _walk_yaml(item, file, diagnostics, (*path, key))
        else:
            for index, item in enumerate(value):
                _walk_yaml(item, file, diagnostics, (*path, index))
    elif isinstance(value, str) and getattr(value, "tag", None) not in (
        None,
        "tag:yaml.org,2002:str",
    ):
        diagnostics.append(
            Diagnostic(file, *_node_position(value), "Explicit YAML tags are forbidden", "error")
        )


def _parse(raw: bytes, name: str) -> object:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00")):
        raise PolicyFileError([Diagnostic(name, 1, 1, "Only UTF-8 files are accepted", "error")])
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise PolicyFileError(
            [Diagnostic(name, 1, 1, "Invalid UTF-8 encoding", "error")]
        ) from error
    parser = YAML(typ="rt")
    parser.allow_duplicate_keys = False
    parser.allow_unicode = True
    parser.max_depth = 64
    parser.constructor.max_alias_count = 0
    try:
        for event in parser.parse(text):
            if getattr(event, "anchor", None) is not None:
                mark = event.start_mark
                raise PolicyFileError(
                    [
                        Diagnostic(
                            name,
                            mark.line + 1,
                            mark.column + 1,
                            "YAML anchors and aliases are forbidden",
                            "error",
                        )
                    ]
                )
            if getattr(event, "tag", None) is not None and str(event.tag) not in _CORE_TAGS:
                mark = event.start_mark
                raise PolicyFileError(
                    [
                        Diagnostic(
                            name,
                            mark.line + 1,
                            mark.column + 1,
                            "Explicit YAML tags are forbidden",
                            "error",
                        )
                    ]
                )
        return parser.load(text)
    except PolicyFileError:
        raise
    except DuplicateKeyError as error:
        mark = getattr(error, "problem_mark", None) or getattr(error, "context_mark", None)
        raise PolicyFileError(
            [
                Diagnostic(
                    name,
                    mark.line + 1 if mark else 1,
                    mark.column + 1 if mark else 1,
                    "Duplicate YAML key",
                    "error",
                )
            ]
        ) from None
    except YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        message = getattr(error, "problem", None) or "Malformed YAML"
        raise PolicyFileError(
            [
                Diagnostic(
                    name,
                    mark.line + 1 if mark else 1,
                    mark.column + 1 if mark else 1,
                    str(message),
                    "error",
                )
            ]
        ) from None


def _file_rule(value: FileRule, kind: Literal["hard_deny", "allow"]) -> Rule:
    return Rule(id=value.id, kind=kind, match=value.match, note=value.note or "")


def _floor_for_platform(platform: Platform) -> tuple[Rule, ...]:

    home = Path.home().as_posix().rstrip("/")
    result = []
    for rule in FLOOR_RULES:
        match = rule.match
        if isinstance(match, PathMatch) and match.glob.startswith("~/"):
            match = PathMatch(glob=home + match.glob[1:])
            rule = Rule(id=rule.id, kind=rule.kind, match=match, note=rule.note)
        result.append(rule)
    return tuple(result)


def _rule_dict(rule: FileRule) -> dict[str, object]:
    return rule.model_dump(mode="json", exclude_none=True)


def _all_rules(data: PolicyFile) -> tuple[Rule, ...]:
    return (
        tuple(_file_rule(item, "hard_deny") for item in data.hard_deny)
        + tuple(_file_rule(item, "allow") for item in data.allow)
        + tuple(_file_rule(item, "allow") for item in data.host_tools.allow)
    )


def _semantic_warnings(
    data: PolicyFile, floor: tuple[Rule, ...], name: str, root: object
) -> list[Diagnostic]:
    warnings: list[Diagnostic] = []
    hard = [*_all_rules(data)[: len(data.hard_deny)], *floor]
    for section, rules in (("allow", data.allow), ("host_tools", data.host_tools.allow)):
        for index, rule in enumerate(rules):
            match = rule.match
            path = (section, index)
            message = None
            if isinstance(match, ExecMatch) and match.binary in {"*", "**"}:
                message = "Allow exec pattern matches everything"
            elif (
                isinstance(match, PathMatch)
                and match.glob in {"**", "/**"}
                or (isinstance(match, PathMatch) and re.fullmatch(r"[a-zA-Z]:/\*\*", match.glob))
            ):
                message = "Allow path glob covers a filesystem root"
            if message:
                warnings.append(Diagnostic(name, *_node_position(root, path), message, "warning"))
            for deny in hard:
                shadowed = type(deny.match) is type(match) and deny.match == match
                if isinstance(match, ExecMatch) and isinstance(deny.match, ExecMatch):
                    argv_covered = deny.match.argv is None or (
                        match.argv is not None and match.argv == deny.match.argv
                    )
                    if not glob.is_magic(match.binary) and argv_covered:
                        shadowed = glob.globmatch(
                            match.binary,
                            deny.match.binary,
                            flags=glob.GLOBSTAR | glob.DOTGLOB | glob.FORCEUNIX | glob.CASE,
                        )
                if (
                    isinstance(match, PathMatch)
                    and isinstance(deny.match, PathMatch)
                    and deny.match.kind in {"path", match.kind}
                    and not glob.is_magic(match.glob)
                ):
                    shadowed = glob.globmatch(
                        match.glob,
                        deny.match.glob,
                        flags=glob.GLOBSTAR | glob.DOTGLOB | glob.FORCEUNIX | glob.CASE,
                    )
                if shadowed:
                    warnings.append(
                        Diagnostic(
                            name,
                            *_node_position(root, path),
                            f"Allow rule is fully shadowed by hard-deny {deny.id}",
                            "warning",
                        )
                    )
                    break
    return warnings


def load_policy_file(
    path: str | Path,
    *,
    platform: Platform = "posix",
    permitted_roots: tuple[str, ...] = (),
) -> LoadResult:
    file_path = Path(path)
    name = str(file_path)
    try:
        with file_path.open("rb") as stream:
            raw = stream.read(MAX_FILE_SIZE + 1)
    except OSError:
        raise
    if len(raw) > MAX_FILE_SIZE:
        raise PolicyFileError([Diagnostic(name, 1, 1, "Policy file exceeds 1 MiB", "error")])
    root = _parse(raw, name)
    diagnostics: list[Diagnostic] = []
    _walk_yaml(root, name, diagnostics)
    if diagnostics:
        raise PolicyFileError(diagnostics)
    try:
        data = PolicyFile.model_validate(root)
    except ValidationError as error:
        for issue in error.errors(include_url=False):
            loc = tuple(issue.get("loc", ()))
            msg = str(issue.get("msg", "Invalid policy"))
            if "Input should be 'deny'" in msg:
                msg = "Only 'deny' is supported; 'judge' is unavailable in v1"
            diagnostics.append(
                Diagnostic(
                    name,
                    *_node_position(root, loc, key_position=issue.get("type") == "extra_forbidden"),
                    msg,
                    "error",
                )
            )
        raise PolicyFileError(diagnostics) from None
    user_rules = _all_rules(data)
    floor_ids = {rule.id for rule in FLOOR_RULES}
    seen: set[str] = set()
    located_rules = [
        *((rule, ("hard_deny", index)) for index, rule in enumerate(data.hard_deny)),
        *((rule, ("allow", index)) for index, rule in enumerate(data.allow)),
        *(
            (rule, ("host_tools", "allow", index))
            for index, rule in enumerate(data.host_tools.allow)
        ),
    ]
    for rule, loc in located_rules:
        if rule.id.startswith("floor."):
            diagnostics.append(
                Diagnostic(
                    name,
                    *_node_position(root, (*loc, "id")),
                    "Rule IDs with reserved prefix 'floor.' are forbidden",
                    "error",
                )
            )
        if rule.id in seen or rule.id in floor_ids:
            diagnostics.append(
                Diagnostic(
                    name,
                    *_node_position(root, (*loc, "id")),
                    f"Duplicate rule id: {rule.id}",
                    "error",
                )
            )
        seen.add(rule.id)
    if diagnostics:
        raise PolicyFileError(diagnostics)
    floor_expanded = _floor_for_platform(platform)
    try:
        policy = PolicySet(
            rules=(*floor_expanded, *user_rules),
            permitted_roots=permitted_roots,
            platform=platform,
            max_write_growth=None if data.preset == "permissive" else 10,
        )
    except (ValueError, ValidationError) as error:
        raise PolicyFileError([Diagnostic(name, 1, 1, str(error), "error")]) from None
    warnings = _semantic_warnings(data, FLOOR_RULES, name, root)
    digest_data = {
        "format_version": data.version,
        "preset": data.preset,
        "hard_deny": [_rule_dict(rule) for rule in data.hard_deny],
        "allow": [_rule_dict(rule) for rule in data.allow],
        "host_tools": data.host_tools.model_dump(mode="json", exclude_none=True),
        "default": data.default,
        "floor": {
            "version": FLOOR_VERSION,
            "rules": [rule.model_dump(mode="json") for rule in FLOOR_RULES],
        },
    }
    policy_hash = hashlib.sha256(rfc8785.dumps(cast(Any, digest_data))).hexdigest()
    return LoadResult(policy, policy_hash, tuple(warnings))
