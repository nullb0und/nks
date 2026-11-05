"""Environment/secret-store configuration; never load a repository .env file."""

import re
from pathlib import Path
from typing import Literal, Self
from urllib.parse import urlsplit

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
    # Inject via environment or _secrets_dir; never generate persistent server keys at startup.
    auth_signing_key: SecretStr | None = None
    auth_signing_kid: str = Field(default="", max_length=64, pattern=r"^[A-Za-z0-9_-]*$")
    auth_verification_keys: dict[str, str] = Field(default_factory=dict, repr=False)
    auth_pepper: SecretStr | None = None
    auth_issuer: str = "saw-gateway"
    auth_audience: str = "saw-gateway-v1"
    registration_invite_required: bool = False
    registration_invite_code: SecretStr | None = None
    auth_rate_window_seconds: int = Field(default=300, ge=1, le=3600)
    auth_ip_limit: int = Field(default=30, ge=1, le=1000)
    auth_account_limit: int = Field(default=10, ge=1, le=100)
    auth_lockout_failures: int = Field(default=5, ge=1, le=20)
    auth_lockout_seconds: int = Field(default=900, ge=1, le=3600)
    auth_public_url: str = "http://127.0.0.1:8000"
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: SecretStr | None = None
    smtp_password: SecretStr | None = None
    smtp_from: str | None = None
    mail_provider: Literal["smtp", "mailpit"] = "smtp"
    mailpit_url: str | None = None
    mailpit_username: SecretStr | None = None
    mailpit_password: SecretStr | None = None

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
        if self.auth_signing_key and (not self.auth_signing_kid or not self.auth_pepper):
            raise ValueError("Auth signing requires a key ID and an abuse-protection secret")
        if self.auth_pepper and len(self.auth_pepper.get_secret_value()) < 32:
            raise ValueError("The abuse-protection secret must contain at least 32 characters")
        if self.registration_invite_required and not self.registration_invite_code:
            raise ValueError("Closed registration requires an invite secret")
        if bool(self.smtp_username) != bool(self.smtp_password):
            raise ValueError("SMTP username and password must be configured together")
        public_origin = urlsplit(self.auth_public_url)
        if (
            public_origin.scheme not in {"http", "https"}
            or not public_origin.hostname
            or public_origin.username
            or public_origin.password
            or public_origin.query
            or public_origin.fragment
            or public_origin.path not in {"", "/"}
        ):
            raise ValueError("Auth public URL must be an origin")
        if self.mail_provider == "mailpit":
            origin = urlsplit(self.mailpit_url or "")
            if (
                self.environment not in {"test", "staging"}
                or origin.scheme != "https"
                or not origin.hostname
                or origin.username
                or origin.password
                or origin.query
                or origin.fragment
                or origin.path not in {"", "/"}
                or not self.mailpit_username
                or not self.mailpit_password
                or not self.smtp_from
            ):
                raise ValueError("Mailpit requires a secured HTTPS test/staging inbox")
        if (
            self.https_only
            and self.auth_signing_key
            and (
                not self.auth_public_url.startswith("https://")
                or (self.mail_provider == "smtp" and (not self.smtp_host or not self.smtp_from))
            )
        ):
            raise ValueError("Staging auth requires an HTTPS public origin and an email provider")
        return self
