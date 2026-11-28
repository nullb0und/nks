"""Redact executor preview segments before fitting their original byte budget."""

import hashlib
import re
from typing import Any

from supervisor.mcp_types import RunCommandResult
from supervisor.secret_filter import filter_secrets

_MARKER = "[...]"


def _trim_start(text: str) -> str:
    return re.sub(r"\A\S+", "", text)


def _trim_end(text: str) -> str:
    return re.sub(r"\S+\Z", "", text)


def _fit(text: str, budget: int) -> str:
    if len(text.encode()) <= budget:
        return text
    marker = _MARKER if budget >= len(_MARKER) else ""
    room = budget - len(marker)
    data = text.encode()
    head = data[: room // 2].decode("utf-8", errors="ignore")
    tail = data[len(data) - (room - room // 2) :].decode("utf-8", errors="ignore") if room else ""
    return _trim_end(head) + marker + _trim_start(tail)


def command_result(reply: dict[str, Any]) -> tuple[RunCommandResult, dict[str, Any]]:
    streams = {name: reply[name] for name in ("stdout", "stderr")}
    incoming = sum(len(text.encode()) for text in streams.values())
    budget = min(30720, incoming)
    truncated = reply["truncated"]
    redacted = False
    evidence: dict[str, Any] = {"exit_code": reply["exit_code"], "log_path": reply["log_path"]}
    for name, text in streams.items():
        encoded = text.encode()
        evidence[f"{name}_bytes"] = len(encoded)
        evidence[f"{name}_sha256"] = hashlib.sha256(encoded).hexdigest()
    cuts = reply.get("preview_cuts")
    if truncated and cuts is None:
        streams = {"stdout": "", "stderr": ""}
    else:
        for name, text in streams.items():
            segments = [text]
            if truncated:
                assert cuts is not None
                cut = cuts[name]
                join = cut["head_tail_join_utf8_byte_offset"]
                if join is not None:
                    encoded = text.encode()
                    segments = [
                        _trim_end(encoded[:join].decode()),
                        _trim_start(encoded[join:].decode()),
                    ]
                elif cut["preview_cut"]:
                    segments = [_trim_end(text)]
                if cut["capture_end_clipped"]:
                    segments[-1] = _trim_end(segments[-1])
                truncated |= "".join(segments) != text
            filtered = [filter_secrets(segment) for segment in segments]
            redacted |= any(part.changed for part in filtered)
            streams[name] = "".join(part.text for part in filtered)
    total = sum(len(text.encode()) for text in streams.values())
    if total > budget:
        truncated = True
        stdout_budget = min(
            len(streams["stdout"].encode()),
            max(budget // 2, budget - len(streams["stderr"].encode())),
        )
        streams["stdout"] = _fit(streams["stdout"], stdout_budget)
        streams["stderr"] = _fit(streams["stderr"], budget - len(streams["stdout"].encode()))
    result: RunCommandResult = {
        "exit_code": reply["exit_code"],
        "stdout": streams["stdout"],
        "stderr": streams["stderr"],
        "truncated": truncated,
    }
    if truncated:
        result["log_path"] = reply["log_path"]
    evidence["truncated"] = truncated
    if redacted:
        evidence["redacted"] = True
    return result, evidence
