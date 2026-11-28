"""SA-22 redaction for complete strings."""

from __future__ import annotations

import re
from array import array
from collections.abc import Iterator
from dataclasses import dataclass

REDACTION = "[REDACTED]"
_SECRET = re.compile(
    r"(?i)\b(?:bearer\s+[^\s,;]+|(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-)"
    r"[a-z0-9_-]{8,}|AKIA[A-Z0-9]{16}|(?:api[_-]?key|password|secret|token)"
    r"""\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+))"""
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

    def replace(match: re.Match[str]) -> str:
        positions.extend(match.span())
        return REDACTION

    filtered = _SECRET.sub(replace, text)
    return FilteredText(filtered, filtered != text, positions)
