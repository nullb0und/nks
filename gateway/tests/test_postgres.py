"""Real Postgres migration/readiness test; uses an explicitly designated test DB."""

import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from gateway.api.app import create_app
from gateway.config import Settings
from pydantic import SecretStr
from sqlalchemy.engine import make_url


@pytest.mark.docker
def test_postgres_migrations_and_http_health(monkeypatch: pytest.MonkeyPatch) -> None:
    url = os.environ.get("SAW_GATEWAY_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set SAW_GATEWAY_TEST_DATABASE_URL to a disposable Postgres *_test database")
    if not (make_url(url).database or "").endswith("_test"):
        pytest.fail("Refusing destructive migration tests against a non-test database")
    monkeypatch.setenv("SAW_GATEWAY_DATABASE_URL", url)
    monkeypatch.setenv("SAW_GATEWAY_ENVIRONMENT", "test")
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    command.upgrade(config, "head")
    command.upgrade(config, "head")  # A repeated deploy is safe.
    settings = Settings(environment="test", database_url=SecretStr(url))
    with TestClient(create_app(settings)) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 200
        command.downgrade(config, "base")
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 503
        command.upgrade(config, "head")
        assert client.get("/readyz").status_code == 200
