"""Environment/secret-store configuration; never load a repository .env file."""

from pathlib import Path
from typing import Literal, Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SAW_GATEWAY_",
        env_file=None,
        extra="ignore",
        frozen=True,
        hide_input_in_errors=True,
    )
    environment: Literal["development", "test", "staging", "production"] = "development"
    database_url: SecretStr = SecretStr("postgresql+psycopg://gateway@127.0.0.1:5432/gateway")
    database_timeout_seconds: float = Field(default=3, gt=0, le=30)
    upstream_timeout_seconds: float = Field(default=30, gt=0, le=120)
    request_timeout_seconds: float = Field(default=40, gt=0, le=180)
    metrics_token: SecretStr | None = None
    sentry_dsn: SecretStr | None = None
    build_revision: str = Field(default="development", pattern=r"^(development|[a-f0-9]{7,40})$")
    port: int = Field(default=8000, ge=1, le=65535)
    forwarded_allow_ips: str = "127.0.0.1"
    migrate_on_start: bool = False
    alembic_config: Path = Path("gateway/alembic.ini")

    @property
    def https_only(self) -> bool:
        return self.environment in {"staging", "production"}

    @property
    def sqlalchemy_url(self) -> str:
        url = make_url(self.database_url.get_secret_value())
        return url.set(drivername="postgresql+psycopg").render_as_string(hide_password=False)

    @model_validator(mode="after")
    def validate_settings(self) -> Self:
        url = make_url(self.database_url.get_secret_value())
        if url.drivername not in {"postgres", "postgresql", "postgresql+psycopg"}:
            raise ValueError("Postgres is required")
        if self.https_only and (
            not url.password
            or not self.metrics_token
            or len(self.metrics_token.get_secret_value()) < 32
        ):
            raise ValueError("Staging requires database credentials and a strong metrics token")
        if self.request_timeout_seconds <= self.upstream_timeout_seconds:
            raise ValueError("Request deadline must exceed the upstream deadline")
        return self
