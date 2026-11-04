"""Email provider boundary; credentials and action tokens never enter telemetry."""

import smtplib
import ssl
from email.message import EmailMessage
from typing import Protocol
from urllib.parse import urlsplit

from httpx2 import Client

from gateway.config import Settings
from gateway.observability import log


class Mailer(Protocol):
    def send(self, email: str, purpose: str, token: str) -> None: ...


def action_message(settings: Settings, purpose: str, token: str) -> tuple[str, str]:
    subject = "Verify your email" if purpose == "verify" else "Reset your password"
    endpoint = "verify-email" if purpose == "verify" else "password-reset/confirm"
    return subject, (
        f"Your one-time {purpose} code is:\n\n{token}\n\n"
        f"Submit it to {settings.auth_public_url.rstrip('/')}/v1/auth/{endpoint}.\n"
        "If you did not request this, ignore this message."
    )


class MailpitHTTPMailer:
    """HTTPS test-mail provider for hosts that block outbound SMTP, never production."""

    def __init__(self, settings: Settings):
        self.settings = settings

    def send(self, email: str, purpose: str, token: str) -> None:
        settings = self.settings
        assert settings.mailpit_url and settings.mailpit_username and settings.mailpit_password
        subject, text = action_message(settings, purpose, token)
        with Client(
            timeout=10,
            follow_redirects=False,
            trust_env=False,
            auth=(
                settings.mailpit_username.get_secret_value(),
                settings.mailpit_password.get_secret_value(),
            ),
        ) as client:
            response = client.post(
                settings.mailpit_url.rstrip("/") + "/api/v1/send",
                json={
                    "From": {"Email": settings.smtp_from},
                    "To": [{"Email": email}],
                    "Subject": subject,
                    "Text": text,
                },
            )
            if response.status_code != 200:
                raise RuntimeError("Test email provider rejected delivery")


class SMTPMailer:
    def __init__(self, settings: Settings):
        self.settings = settings
        origin = urlsplit(settings.auth_public_url)
        if (
            origin.scheme not in {"http", "https"}
            or not origin.hostname
            or origin.username
            or origin.password
            or origin.query
            or origin.fragment
            or origin.path not in {"", "/"}
        ):
            raise ValueError("Auth public URL must be an origin")

    def send(self, email: str, purpose: str, token: str) -> None:
        settings = self.settings
        assert settings.smtp_host and settings.smtp_from
        message = EmailMessage()
        message["From"] = settings.smtp_from
        message["To"] = email
        subject, text = action_message(settings, purpose, token)
        message["Subject"] = subject
        # No token in a URL: avoids browser history, referrers, proxy/access logs.
        message.set_content(text)
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=5) as connection:
            connection.ehlo()
            connection.starttls(context=ssl.create_default_context())
            connection.ehlo()
            if settings.smtp_username and settings.smtp_password:
                connection.login(
                    settings.smtp_username.get_secret_value(),
                    settings.smtp_password.get_secret_value(),
                )
            connection.send_message(message)


def deliver(mailer: Mailer, email: str, purpose: str, token: str) -> None:
    # Runs after the HTTP response, so SMTP behavior cannot enumerate accounts.
    try:
        mailer.send(email, purpose, token)
    except Exception:
        log.error("gateway_error", extra={"error_type": "EmailDeliveryError"})
