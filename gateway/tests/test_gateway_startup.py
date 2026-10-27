"""Free Render startup migrates before accepting any HTTP traffic."""

from typing import Any

import pytest
import uvicorn
from alembic import command
from gateway.config import Settings

from gateway import __main__ as entry


def test_migrations_run_before_app_and_server(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    config = Settings(environment="test", migrate_on_start=True)
    monkeypatch.setattr(entry, "configure_logging", lambda: None)
    monkeypatch.setattr(entry, "Settings", lambda: config)
    monkeypatch.setattr(command, "upgrade", lambda *args: calls.append("migrate"))
    monkeypatch.setattr(entry, "create_app", lambda settings: calls.append("app"))
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: calls.append("serve"))
    entry.main()
    assert calls == ["migrate", "app", "serve"]


def test_failed_migration_never_starts_http(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def broken(*args: Any) -> None:
        raise RuntimeError("secret-internal-db-error")

    monkeypatch.setattr(entry, "configure_logging", lambda: None)
    monkeypatch.setattr(
        entry, "Settings", lambda: Settings(environment="test", migrate_on_start=True)
    )
    monkeypatch.setattr(command, "upgrade", broken)
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: calls.append("serve"))
    with pytest.raises(SystemExit) as error:
        entry.main()
    assert error.value.code == 1 and not calls
