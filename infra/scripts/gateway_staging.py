"""Prepare, run and verify isolated HTTPS/Postgres/STARTTLS staging without external accounts."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import re
import secrets
import ssl
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from httpx2 import Client, Response

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / ".tools" / "sa18-staging"
COMPOSE = ROOT / "gateway" / "compose.staging.yaml"
ORIGIN = "https://localhost:58443"
INBOX = "https://localhost:58025"
SMTP_SECURITY_PROBE = """
import smtplib
import socket
import ssl
from gateway.config import Settings
s = Settings()
context = ssl.create_default_context()
with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=5) as smtp:
    smtp.ehlo()
    assert smtp.mail('probe@example.com')[0] >= 500
    smtp.starttls(context=context)
    smtp.ehlo()
    assert smtp.mail('probe@example.com')[0] >= 500
    smtp.login(s.smtp_username.get_secret_value(), s.smtp_password.get_secret_value())
    assert smtp.mail('probe@example.com')[0] == 250
    smtp.rset()
with socket.create_connection((s.smtp_host, s.smtp_port), timeout=5) as sock:
    smtp = smtplib.SMTP(timeout=5)
    smtp.sock = sock
    smtp.file = None
    assert smtp.getreply()[0] == 220
    smtp.ehlo()
    assert smtp.docmd('STARTTLS')[0] == 220
    try:
        context.wrap_socket(sock, server_hostname='wrong.invalid')
    except ssl.SSLCertVerificationError:
        pass
    else:
        raise RuntimeError('A mismatching SMTP certificate hostname was accepted')
print('SMTP TLS, authentication and hostname checks passed')
"""


def write_private(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)


def pem_private(key: ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def write_env(path: Path, values: dict[str, str]) -> None:
    # Compose reads this explicit generated env_file; Settings never loads a checkout .env.
    write_private(path, "".join(f"{name}={json.dumps(value)}\n" for name, value in values.items()))


def prepare() -> None:
    STATE.mkdir(parents=True, exist_ok=True)
    STATE.chmod(0o700)
    if os.name == "nt":
        identity = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            check=True,
            capture_output=True,
            text=True,
        )
        sid = next(csv.reader(identity.stdout.splitlines()))[1]
        if not re.fullmatch(r"S-[0-9-]+", sid):
            raise RuntimeError("Could not resolve the staging secrets owner")
        subprocess.run(
            ["icacls", str(STATE), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"],
            check=True,
            capture_output=True,
            text=True,
        )
    if (STATE / "credentials.json").exists():
        return  # Reusing the Postgres volume requires reusing its generated credentials.
    for name in ("tls", "mail"):
        (STATE / name).mkdir(exist_ok=True)
        (STATE / name).chmod(0o700)
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SA-18 isolated staging CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    (STATE / "tls" / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for name in ("https", "mailpit"):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName(name),
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        (STATE / "tls" / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        write_private(STATE / "tls" / f"{name}-key.pem", pem_private(key))
    # The CA private key is deliberately not retained or installed into the OS trust store.
    credentials = {
        name: secrets.token_urlsafe(32)
        for name in (
            "database_password",
            "smtp_password",
            "inbox_password",
            "invite_code",
            "metrics_token",
            "auth_pepper",
        )
    }
    write_env(
        STATE / "postgres.env",
        {
            "POSTGRES_DB": "gateway_staging",
            "POSTGRES_USER": "gateway",
            "POSTGRES_PASSWORD": credentials["database_password"],
        },
    )
    write_env(
        STATE / "gateway.env",
        {
            f"SAW_GATEWAY_{name}": value
            for name, value in {
                "ENVIRONMENT": "staging",
                "MIGRATE_ON_START": "true",
                "DATABASE_URL": f"postgresql+psycopg://gateway:{credentials['database_password']}@postgres/gateway_staging",
                "METRICS_TOKEN": credentials["metrics_token"],
                "AUTH_PEPPER": credentials["auth_pepper"],
                "AUTH_SIGNING_KEY": pem_private(ed25519.Ed25519PrivateKey.generate()),
                "AUTH_SIGNING_KID": "local-staging-1",
                "AUTH_PUBLIC_URL": ORIGIN,
                "FORWARDED_ALLOW_IPS": "172.29.218.10",
                "SMTP_HOST": "mailpit",
                "SMTP_PORT": "1025",
                "SMTP_USERNAME": "gateway",
                "SMTP_PASSWORD": credentials["smtp_password"],
                "SMTP_FROM": "staging@example.com",
                "REGISTRATION_INVITE_REQUIRED": "true",
                "REGISTRATION_INVITE_CODE": credentials["invite_code"],
            }.items()
        },
    )
    write_private(STATE / "mail" / "smtp.auth", f"gateway:{credentials['smtp_password']}\n")
    write_private(STATE / "mail" / "inbox.auth", f"reviewer:{credentials['inbox_password']}\n")
    (STATE / "nginx.conf").write_text(
        """
events {}
http {
    access_log off;
    error_log /dev/stderr warn;
    server {
        listen 8443 ssl;
        ssl_certificate /tls/https.pem;
        ssl_certificate_key /tls/https-key.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        location / {
            proxy_pass http://gateway:8000;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-For $remote_addr;
        }
    }
}
""",
        encoding="utf-8",
    )
    write_private(STATE / "credentials.json", json.dumps(credentials))


def compose(*args: str, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", "--project-name", "saw-sa18-staging", "--file", str(COMPOSE), *args],
        env={**os.environ, "SA18_STAGING_DIR": str(STATE)},
        check=True,
        text=True,
        capture_output=capture,
    )


def expect(response: Response, status: int) -> Response:
    if response.status_code != status:
        # Never print response bodies, credentials, or submitted email codes on failure.
        raise RuntimeError(f"Unexpected HTTP status {response.status_code}, expected {status}")
    return response


def mailbox_code(mail: Client, recipient: str, subject: str) -> str:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        listing = expect(mail.get(INBOX + "/api/v1/messages"), 200).json()
        for item in listing["messages"]:
            if item["Subject"] != subject or not any(
                to["Address"] == recipient for to in item["To"]
            ):
                continue
            message = expect(mail.get(INBOX + "/api/v1/message/" + item["ID"]), 200).json()
            token = re.search(r"(?m)^([A-Za-z0-9_-]{43})\r?$", message["Text"])
            if token:
                return token.group(1)
        time.sleep(0.2)
    raise RuntimeError("Expected SMTP message was not delivered to the staging inbox")


def verify() -> dict[str, Any]:
    credentials = json.loads((STATE / "credentials.json").read_text(encoding="utf-8"))
    context = ssl.create_default_context(cafile=str(STATE / "tls" / "ca.pem"))
    recipient = f"sa18-{secrets.token_hex(8)}@example.com"
    password, new_password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    canaries = [recipient, password, new_password]
    compose("exec", "-T", "gateway", "python", "-c", SMTP_SECURITY_PROBE, capture=True)
    with (
        Client(verify=context, trust_env=False, follow_redirects=False, timeout=5) as api,
        Client(
            verify=context,
            trust_env=False,
            follow_redirects=False,
            timeout=5,
            auth=("reviewer", credentials["inbox_password"]),
        ) as mail,
    ):
        ready = expect(api.get(ORIGIN + "/readyz"), 200)
        if "max-age=" not in ready.headers.get("strict-transport-security", ""):
            raise RuntimeError("Staging ingress did not preserve HSTS")
        expect(api.get(ORIGIN + "/v1/me"), 401)
        expect(
            api.post(
                ORIGIN + "/v1/auth/register",
                json={
                    "email": recipient,
                    "password": password,
                    "invite_code": credentials["invite_code"],
                },
            ),
            202,
        )
        code = mailbox_code(mail, recipient, "Verify your email")
        canaries.append(code)
        expect(api.post(ORIGIN + "/v1/auth/verify-email", json={"token": code}), 204)
        body = {"email": recipient, "password": password}
        first = expect(api.post(ORIGIN + "/v1/auth/login", json=body), 200).json()
        second = expect(api.post(ORIGIN + "/v1/auth/login", json=body), 200).json()
        canaries.extend([first["access_token"], first["refresh_token"]])
        expect(
            api.get(
                ORIGIN + "/v1/me",
                headers={
                    "Authorization": "Bearer " + first["access_token"],
                },
            ),
            200,
        )
        known = expect(
            api.post(
                ORIGIN + "/v1/auth/password-reset/request",
                json={
                    "email": recipient,
                },
            ),
            202,
        )
        reset = mailbox_code(mail, recipient, "Reset your password")
        canaries.append(reset)
        unknown = expect(
            api.post(
                ORIGIN + "/v1/auth/password-reset/request",
                json={
                    "email": f"absent-{secrets.token_hex(8)}@example.com",
                },
            ),
            202,
        )
        if known.json() != unknown.json():
            raise RuntimeError("Reset request responses reveal account existence")
        reset_body = {"token": reset, "password": new_password}
        expect(api.post(ORIGIN + "/v1/auth/password-reset/confirm", json=reset_body), 204)
        expect(api.post(ORIGIN + "/v1/auth/password-reset/confirm", json=reset_body), 400)
        expect(api.post(ORIGIN + "/v1/auth/login", json=body), 401)
        for pair in (first, second):
            expect(
                api.get(
                    ORIGIN + "/v1/me",
                    headers={
                        "Authorization": "Bearer " + pair["access_token"],
                    },
                ),
                401,
            )
            expect(
                api.post(
                    ORIGIN + "/v1/auth/refresh",
                    json={
                        "refresh_token": pair["refresh_token"],
                    },
                ),
                401,
            )
        fresh = expect(
            api.post(
                ORIGIN + "/v1/auth/login",
                json={
                    "email": recipient,
                    "password": new_password,
                },
            ),
            200,
        ).json()
        expect(
            api.get(
                ORIGIN + "/v1/me",
                headers={
                    "Authorization": "Bearer " + fresh["access_token"],
                },
            ),
            200,
        )
        canaries.extend([fresh["access_token"], fresh["refresh_token"]])
    logs = compose("logs", "--no-color", "gateway", "https", capture=True)
    if any(secret in logs.stdout + logs.stderr for secret in canaries):
        raise RuntimeError("Staging logs contain a sensitive canary")
    result = {
        "date": datetime.now(UTC).isoformat(),
        "environment": "isolated local Docker staging",
        "gateway_origin": ORIGIN,
        "mailbox_origin": INBOX,
        "https_certificate_verification": "passed",
        "hsts": "passed",
        "smtp": "Mailpit STARTTLS with certificate verification and SMTP authentication",
        "smtp_plaintext_rejected": "passed",
        "smtp_unauthenticated_rejected": "passed",
        "smtp_hostname_mismatch_rejected": "passed",
        "verification_email_delivery": "passed",
        "password_reset_email_delivery": "passed",
        "reset_confirm": "passed",
        "reset_code_replay_rejected": "passed",
        "old_password_rejected": "passed",
        "all_old_sessions_revoked": "passed",
        "new_password_login": "passed",
        "uniform_unknown_account_response": "passed",
        "credential_canaries_absent_from_logs": "passed",
        "external_mailbox_deliverability": (
            "not exercised; messages remain in the private Mailpit inbox"
        ),
    }
    (STATE / "verification.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "up", "verify", "down"])
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare()
        elif args.command == "up":
            prepare()
            compose("up", "--detach", "--build", "--wait", "--wait-timeout", "120")
        elif args.command == "verify":
            print(json.dumps(verify(), indent=2))
        elif (STATE / "postgres.env").is_file() and (STATE / "gateway.env").is_file():
            compose("down")  # Persistent test data is retained; no automatic volume deletion.
    except Exception:
        parser.exit(
            1, "Staging operation failed; inspect local service health and configuration.\n"
        )
    print(f"Staging {args.command} succeeded. Gateway {ORIGIN}; inbox {INBOX}")


if __name__ == "__main__":
    main()
