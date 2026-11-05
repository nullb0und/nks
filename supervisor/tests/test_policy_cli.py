from __future__ import annotations

from pathlib import Path

import pytest
from supervisor.policy.cli import main


def test_cli_success_and_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(
        "version: 1\npreset: balanced\nhard_deny: []\nallow:\n - id: all\n"
        '   match: {kind: exec, binary: "*"}\n'
        "host_tools: {default: deny, allow: []}\ndefault: deny\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("sys.argv", ["sa-policy", "validate", str(path)])
    try:
        main()
    except SystemExit as error:
        assert error.code == 0
    out = capsys.readouterr()
    assert out.out.startswith("OK ")
    assert ": warning: " in out.err


def test_cli_invalid_exit_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "p.yaml"
    path.write_text("invalid: true\n", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["sa-policy", "validate", str(path)])
    try:
        main()
    except SystemExit as error:
        assert error.code == 1
    assert ": error: " in capsys.readouterr().err


def test_cli_io_exit_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.argv", ["sa-policy", "validate", str(tmp_path / "missing.yaml")])
    try:
        main()
    except SystemExit as error:
        assert error.code == 2
    assert ":1:1: error: " in capsys.readouterr().err
