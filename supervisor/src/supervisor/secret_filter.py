"""SA-22 redaction for complete strings."""

from __future__ import annotations

import re
from array import array
from collections.abc import Iterator
from dataclasses import dataclass

REDACTION = "[REDACTED]"
_PEM_LABEL = r"(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?"
_PEM_START = re.compile(rf"-----BEGIN {_PEM_LABEL}-----", re.IGNORECASE)
_PEM_END = re.compile(rf"-----END {_PEM_LABEL}-----", re.IGNORECASE)
_SECRET = re.compile(
    rf"-----BEGIN ({_PEM_LABEL})-----[\s\S]*?(?:-----END \1-----|\Z)|"
    r"\b(?:https?|postgres(?:ql)?|mysql|redis(?:s)?|mongodb(?:\+srv)?)://"
    r"(?P<credentials>[^\s/@:]*:[^\s/@]+)@|"
    r"\bglpat-[a-z0-9_-]{20,}|"
    r"\b(?:bearer\s+[^\s,;]+|(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-)"
    r"[a-z0-9_-]{8,}|AKIA[A-Z0-9]{16}|(?:api[_-]?key|password|secret|token)"
    r"""\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+))""",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class FilteredText:
    text: str
    changed: bool
    _positions: array[int]

    @property
    def spans(self) -> Iterator[tuple[int, int]]:
        positions = iter(self._positions)
        return zip(positions, positions, strict=True)


def filter_secrets(text: str) -> FilteredText:
    """Return redacted text and half-open character spans in the original string."""
    # A bounded file can still contain many short matches. Store their offsets compactly.
    positions = array("Q")

    # A command-preview tail can begin inside a key whose BEGIN marker was cut.
    # Discard that leading fragment through its END marker before projecting it.
    first_end = _PEM_END.search(text)
    first_start = _PEM_START.search(text)
    if first_end is not None and (first_start is None or first_end.start() < first_start.start()):
        positions.extend((0, first_end.end()))

    for match in _SECRET.finditer(text):
        start, end = match.span("credentials") if match["credentials"] is not None else match.span()
        if positions and start <= positions[-1]:
            positions[-1] = max(positions[-1], end)
        else:
            positions.extend((start, end))
    parts: list[str] = []
    cursor = 0
    offsets = iter(positions)
    for start, end in zip(offsets, offsets, strict=True):
        parts.extend((text[cursor:start], REDACTION))
        cursor = end
    parts.append(text[cursor:])
    return FilteredText("".join(parts), bool(positions), positions)
