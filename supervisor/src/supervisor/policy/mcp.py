"""MCP-only static command inspection and Linux guest policy scope."""

import shlex
from dataclasses import dataclass
from functools import lru_cache
from pathlib import PurePosixPath

from .adapter import events_from_message
from .engine import PolicySet
from .models import PolicyEvent, Rule
from .normalizer import Unparseable, normalize_command
from .paths import normalize_path, within_roots

# Ubuntu/Debian packaged tools, official Node's /usr/local/bin, and workspace scripts.
GUEST_EXECUTABLE_ROOTS = ("/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin")
DETACH_COMMANDS = frozenset(
    {
        "setsid",
        "disown",
        "at",
        "batch",
        "systemd-run",
        "daemonize",
        "start-stop-daemon",
        "screen",
        "tmux",
        "coproc",
    }
)
INTERPRETERS = frozenset({"python", "python3", "bash", "sh", "node"})


@dataclass(frozen=True)
class CommandPlan:
    events: tuple[PolicyEvent, ...]
    scripts: tuple[str, ...]


@lru_cache(maxsize=16)
def guest_exec_policy(rules: tuple[Rule, ...]) -> PolicySet:
    return PolicySet(
        rules=rules, platform="posix", permitted_roots=("/workspace", *GUEST_EXECUTABLE_ROOTS)
    )


def inspect_command(command: str, cwd: str) -> CommandPlan:
    if not within_roots(normalize_path(cwd, "posix"), ("/workspace",)):
        raise ValueError("Invalid command cwd")
    parsed = normalize_command(command)
    if isinstance(parsed, Unparseable) or any(char in command for char in "$`"):
        raise ValueError("Unparseable command")
    if any(
        (
            parsed.has_substitution,
            parsed.has_eval,
            parsed.pipe_to_shell,
            parsed.has_heredoc,
            parsed.has_unresolved_var,
            parsed.has_dynamic_word,
            parsed.has_pipeline,
            parsed.has_group,
        )
    ):
        raise ValueError("Unsupported shell effect")
    events = []
    scripts = []
    for item in parsed.commands:
        if not item.argv or item.redirects or item.env_assignments or item.background:
            raise ValueError("Unsupported command effect")
        binary, *args = item.argv
        name = PurePosixPath(binary).name
        if name in DETACH_COMMANDS:
            raise ValueError("Detached command")
        if name in {"mkdir", "touch", "tee", "cp", "mv", "rm", "truncate", "install"}:
            for argument in args:
                if not argument.startswith("-") and within_roots(
                    normalize_path(argument, "posix", cwd), ("/workspace/.sa",)
                ):
                    raise ValueError("Protected command write")
        script = None
        if name in INTERPRETERS:
            if not args or args[0].startswith("-"):
                raise ValueError("Ambiguous interpreter")
            script = normalize_path(args[0], "posix", cwd)
        elif "/" in binary:
            candidate = normalize_path(binary, "posix", cwd)
            if within_roots(candidate, ("/workspace",)):
                script = candidate
        if script is not None:
            if not within_roots(script, ("/workspace",)) or within_roots(
                script, ("/workspace/.sa",)
            ):
                raise ValueError("Invalid script path")
            scripts.append(script)
            events.append(PolicyEvent(kind="exec", command=binary, argv=tuple(args), cwd=cwd))
        else:
            if item.inline_code is not None:
                raise ValueError("Unsupported inline code")
            events.extend(
                events_from_message(
                    {
                        "schema_version": 1,
                        "type": "exec.request",
                        "payload": {"command": shlex.join(item.argv), "cwd": cwd},
                    }
                )
            )
    return CommandPlan(tuple(events), tuple(dict.fromkeys(scripts)))
