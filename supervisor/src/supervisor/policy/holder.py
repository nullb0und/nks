"""Atomic publication of immutable per-session policy snapshots."""

from dataclasses import dataclass
from pathlib import Path

from .engine import PolicySet


@dataclass(frozen=True)
class PolicySnapshot:
    policy_set: PolicySet
    policy_hash: str
    source_name: str
    source_path: Path | None


class PolicyHolder:
    """Readers observe one complete snapshot reference without taking a lock."""

    def __init__(self, snapshot: PolicySnapshot) -> None:
        self._snapshot = snapshot

    def get(self) -> PolicySnapshot:
        return self._snapshot

    def swap(self, new_snapshot: PolicySnapshot) -> None:
        self._snapshot = new_snapshot
