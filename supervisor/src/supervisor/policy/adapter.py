"""Convert already schema-validated SA-7 requests into bounded pure events."""

import shlex
from collections.abc import Mapping
from pathlib import PurePosixPath

from .models import PolicyEvent
from .normalizer import Unparseable, normalize_command


def event_from_message(message: Mapping[str, object]) -> PolicyEvent:
    events = events_from_message(message)
    if len(events) != 1:
        raise ValueError("Expected one policy event")
    return events[0]


def events_from_message(message: Mapping[str, object]) -> tuple[PolicyEvent, ...]:
    if type(message.get("schema_version")) is not int or message["schema_version"] != 1:
        raise ValueError("Unsupported message version")
    payload = message.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("Missing payload")
    kind = message.get("type")
    allowed_fields = {
        "exec.request": {"command", "cwd", "script", "task_context", "timeout_ms"},
        "host.request": {"command", "cwd", "timeout_ms"},
        "file.request": {"path", "destination"},
        "file.submit": {"path", "content", "patch"},
        "net.connect": {"host", "port", "protocol", "sni"},
    }
    if not isinstance(kind, str) or kind not in allowed_fields:
        raise ValueError("Unsupported policy message")
    if payload.keys() - allowed_fields[kind]:
        raise ValueError("Unknown payload fields")
    if "timeout_ms" in payload and (
        type(payload["timeout_ms"]) is not int or payload["timeout_ms"] < 1
    ):
        raise ValueError("Invalid timeout")
    if "task_context" in payload and not isinstance(payload["task_context"], str):
        raise ValueError("Invalid task context")
    if kind == "exec.request":
        command = payload.get("command")
        if (
            not isinstance(command, str)
            or "script" in payload
            or any(char in command for char in "$`")
        ):
            raise ValueError("Expected shell command without separate script")
        parsed = normalize_command(command)
        if isinstance(parsed, Unparseable):
            raise ValueError("Unparseable command")
        # The exec policy only authorizes executable/argument events. The
        # remaining effects need a broker or content scanner before execution.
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
            raise ValueError("Command requires separate effect authorization")
        events = []
        for item in parsed.commands:
            if (
                not item.argv
                or item.redirects
                or item.env_assignments
                or item.background
                or item.inline_code is not None
                or PurePosixPath(item.argv[0]).name
                in {
                    "sh",
                    "bash",
                    "dash",
                    "ash",
                    "zsh",
                    "ksh",
                    "time",
                    "builtin",
                    "command",
                    "exec",
                    "xargs",
                    "sudo",
                    "env",
                    "nohup",
                    "python",
                    "python3",
                    "node",
                    "perl",
                    "trap",
                    "alias",
                    "enable",
                    "hash",
                    "cd",
                    "set",
                    "export",
                    "unset",
                    "read",
                    "readonly",
                    "shift",
                    "umask",
                    "ulimit",
                    "local",
                    "declare",
                    "typeset",
                    "unalias",
                    "getopts",
                    "pushd",
                    "popd",
                    "shopt",
                }
            ):
                raise ValueError("Command requires separate effect authorization")
            events.append(
                PolicyEvent.model_validate(
                    {
                        "kind": "exec",
                        "command": item.argv[0],
                        "argv": item.argv[1:],
                        "cwd": payload.get("cwd"),
                    }
                )
            )
        return tuple(events)
    if kind == "host.request":
        command = payload.get("command")
        # Host shell grammars are deferred to SA-40.
        if (
            not isinstance(command, str)
            or len(command) > 4096
            or any(c in command for c in ";|&<>`$\n\r")
            or "script" in payload
        ):
            raise ValueError("Shell composition requires SA-20")
        tokens = shlex.split(command, posix=True)
        if not tokens or len(tokens) > 129 or "=" in tokens[0]:
            raise ValueError("Expected a single literal command")
        return (
            PolicyEvent.model_validate(
                {
                    "kind": "exec" if kind == "exec.request" else "host_tool",
                    "command": tokens[0],
                    "argv": tuple(tokens[1:]),
                    "cwd": payload.get("cwd"),
                }
            ),
        )
    if kind in {"file.request", "file.submit"}:
        if kind == "file.submit":
            fields = payload.keys() & {"content", "patch"}
            if len(fields) != 1:
                raise ValueError("Expected content or patch")
            field = next(iter(fields))
            if not isinstance(payload[field], str) or (field == "patch" and not payload[field]):
                raise ValueError("Invalid file submission")
        # Destination is a second access and needs its own independently checked event.
        if "destination" in payload:
            raise ValueError("File destinations require separate broker authorization")
        return (PolicyEvent.model_validate({"kind": "path", "path": payload.get("path")}),)
    if kind == "net.connect":
        if payload.get("sni", payload.get("host")) != payload.get("host"):
            raise ValueError("Distinct SNI requires separate authorization")
        return (
            PolicyEvent.model_validate(
                {
                    "kind": "network",
                    **{key: payload.get(key) for key in ("host", "port", "protocol")},
                }
            ),
        )
    raise ValueError("Unsupported policy message")
