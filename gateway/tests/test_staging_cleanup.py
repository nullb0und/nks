"""An early CI failure must not create a second failure in staging cleanup."""

import sys
from pathlib import Path
from typing import Any

import pytest

from infra.scripts import gateway_staging


@pytest.mark.parametrize("prepared", [False, True])
def test_cleanup_only_invokes_compose_for_prepared_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prepared: bool
) -> None:
    calls: list[tuple[str, ...]] = []

    def compose(*args: str, **kwargs: Any) -> None:
        calls.append(args)

    monkeypatch.setattr(gateway_staging, "STATE", tmp_path)
    monkeypatch.setattr(gateway_staging, "compose", compose)
    monkeypatch.setattr(sys, "argv", ["gateway_staging", "down"])
    if prepared:
        (tmp_path / "postgres.env").touch()
        (tmp_path / "gateway.env").touch()
    gateway_staging.main()
    assert calls == ([("down",)] if prepared else [])
