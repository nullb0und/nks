"""The production email adapter requires verified TLS and never logs provider errors."""

import logging
import smtplib
import ssl
from email.message import EmailMessage
from types import TracebackType

import pytest
from gateway.auth import mail as mail_module
from gateway.auth.mail import MailpitHTTPMailer, SMTPMailer, deliver
from gateway.config import Settings
from httpx2 import Client as HTTPClient
from httpx2 import MockTransport, Request, Response
from pydantic import SecretStr


def test_smtp_starttls_and_message_use_body_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    messages: list[EmailMessage] = []

    class SMTP:
        def __init__(self, host: str, port: int, timeout: int):
            assert (host, port, timeout) == ("smtp.example.com", 587, 5)

        def __enter__(self) -> "SMTP":
            return self

        def __exit__(
            self,
            kind: type[BaseException] | None,
            value: BaseException | None,
            traceback: TracebackType | None,
        ) -> None:
            pass

        def ehlo(self) -> None:
            calls.append("ehlo")

        def starttls(self, *, context: ssl.SSLContext) -> None:
            assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
            calls.append("tls")

        def login(self, username: str, password: str) -> None:
            assert (username, password) == ("test-user", "test-password")
            calls.append("login")

        def send_message(self, message: EmailMessage) -> None:
            messages.append(message)
            calls.append("send")

    monkeypatch.setattr(smtplib, "SMTP", SMTP)
    settings = Settings(
        environment="test",
        smtp_host="smtp.example.com",
        smtp_from="sender@example.com",
        smtp_username=SecretStr("test-user"),
        smtp_password=SecretStr("test-password"),
        auth_public_url="https://gateway.example.com",
    )
    provider = SMTPMailer(settings)
    for purpose in ("verify", "reset"):
        deliver(provider, "person@example.com", purpose, "one-time-secret-canary")
    assert calls == ["ehlo", "tls", "ehlo", "login", "send"] * 2
    for message in messages:
        content = message.get_content()
        assert "one-time-secret-canary" in content
        assert "token=" not in content
        assert "one-time-secret-canary" not in str(message.items())
        assert "test-password" not in message.as_string()


def test_delivery_failure_is_generic(caplog: pytest.LogCaptureFixture) -> None:
    class Broken:
        def send(self, email: str, purpose: str, token: str) -> None:
            raise RuntimeError(f"provider-error {email} {token}")

    with caplog.at_level(logging.ERROR, logger="gateway"):
        deliver(Broken(), "private@example.com", "reset", "private-token")
    assert caplog.records[-1].__dict__["error_type"] == "EmailDeliveryError"
    assert all(
        secret not in caplog.text
        for secret in ("private@example.com", "private-token", "provider-error")
    )


@pytest.mark.parametrize(
    "origin",
    [
        "https://user:password@example.com",
        "https://example.com/path",
        "https://example.com?token=private",
        "file:///etc/passwd",
    ],
)
def test_public_email_origin_is_validated(origin: str) -> None:
    with pytest.raises(ValueError):
        SMTPMailer(Settings(environment="test", auth_public_url=origin))


def test_secret_configuration_masks_values_and_requires_smtp_pair() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Settings(environment="test", smtp_username=SecretStr("only-one"))
    with pytest.raises(ValidationError):
        Settings(environment="test", auth_pepper=SecretStr("short"))
    settings = Settings(environment="test", auth_pepper=SecretStr("pepper-canary-" + "x" * 32))
    assert "pepper-canary" not in repr(settings)


@pytest.mark.parametrize("status", [200, 302, 400])
def test_https_test_mail_provider_has_auth_and_never_follows_redirects(
    status: int,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import json

    seen: list[str] = []

    def handle(request: Request) -> Response:
        seen.append(str(request.url))
        assert request.headers["authorization"].startswith("Basic ")
        body = json.loads(request.content)
        assert body["To"] == [{"Email": "recipient@example.com"}]
        assert "mail-code-canary" in body["Text"]
        return Response(status, headers={"Location": "https://untrusted.example"})

    monkeypatch.setattr(
        mail_module,
        "Client",
        lambda **kw: HTTPClient(
            transport=MockTransport(handle),
            **kw,
        ),
    )
    settings = Settings(
        environment="test",
        mail_provider="mailpit",
        mailpit_url="https://inbox.example.com",
        mailpit_username=SecretStr("gateway"),
        mailpit_password=SecretStr("provider-secret-canary"),
        smtp_from="sender@example.com",
    )
    with caplog.at_level(logging.ERROR, logger="gateway"):
        deliver(MailpitHTTPMailer(settings), "recipient@example.com", "reset", "mail-code-canary")
    assert seen == ["https://inbox.example.com/api/v1/send"]
    assert all(
        value not in caplog.text
        for value in ("recipient@example.com", "mail-code-canary", "provider-secret-canary")
    )
    assert bool(caplog.records) == (status != 200)


def test_test_mail_provider_is_disabled_in_production() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="Mailpit requires"):
        Settings(
            environment="production",
            database_url=SecretStr("postgresql://u:test-only@db/gw"),
            metrics_token=SecretStr("m" * 32),
            mail_provider="mailpit",
            mailpit_url="https://inbox.example.com",
            smtp_from="sender@example.com",
            mailpit_username=SecretStr("user"),
            mailpit_password=SecretStr("test-secret"),
        )
