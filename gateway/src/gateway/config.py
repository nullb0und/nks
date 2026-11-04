"""Environment/secret-store configuration; never load a repository .env file."""

import re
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
    # Gateway-only secrets. Never supplied through chat request payloads.
    chat_token: SecretStr | None = None
    claude_api_key: SecretStr | None = None
    claude_model_aliases: dict[str, str] = Field(default_factory=dict)
    chat_max_tools: int = Field(default=32, ge=0, le=128)
    chat_max_tokens: int = Field(default=4096, ge=1, le=32768)
    claude_connect_timeout_seconds: float = Field(default=5, gt=0, le=30)
    claude_total_timeout_seconds: float = Field(default=30, gt=0, le=120)
    claude_max_retries: int = Field(default=2, ge=0, le=5)
    claude_retry_base_seconds: float = Field(default=0.5, gt=0, le=10)
    claude_response_max_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=8 * 1024 * 1024)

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
        if (
            self.claude_api_key
            and self.claude_total_timeout_seconds >= self.request_timeout_seconds
        ):
            raise ValueError("Request deadline must exceed the Claude deadline")
        if self.chat_token and len(self.chat_token.get_secret_value()) < 32:
            raise ValueError("The temporary chat credential must contain at least 32 characters")
        if any(
            not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", alias)
            or not re.fullmatch(r"[A-Za-z0-9._:-]{1,200}", model)
            for alias, model in self.claude_model_aliases.items()
        ):
            raise ValueError("Invalid Claude model alias configuration")
        return self
