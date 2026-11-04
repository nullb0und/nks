"""Fixed-algorithm access tokens and bounded Argon2id password handling."""

import hashlib
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from threading import BoundedSemaphore
from typing import Any
from uuid import UUID, uuid4

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import HTTPException
from zxcvbn import zxcvbn  # type: ignore[import-untyped]

from gateway.config import Settings

ACCESS_SECONDS = 15 * 60
REFRESH_DAYS = 30
# RFC 9106 low-memory profile: 64 MiB, three passes, four lanes.
PASSWORD_HASHER = PasswordHasher(
    time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16, type=Type.ID
)
DUMMY_HASH = PASSWORD_HASHER.hash(secrets.token_urlsafe(32))
# The single-worker staging entrypoint runs on a small instance. Bound Argon2 memory
# independently of the web framework's larger thread pool (2 x 64 MiB per process).
PASSWORD_SLOTS = BoundedSemaphore(2)


@contextmanager
def password_work() -> Iterator[None]:
    if not PASSWORD_SLOTS.acquire(timeout=1):
        raise HTTPException(503, headers={"Retry-After": "1"})
    try:
        yield
    finally:
        PASSWORD_SLOTS.release()


def hash_password(password: str) -> str:
    with password_work():
        return PASSWORD_HASHER.hash(password)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_password_strength(password: str, email: str = "") -> None:
    if not 12 <= len(password) <= 128 or zxcvbn(password[:72], user_inputs=[email])["score"] < 3:
        raise HTTPException(422)


def verify_password(encoded: str, password: str) -> bool:
    try:
        with password_work():
            return PASSWORD_HASHER.verify(encoded, password)
    except (VerificationError, InvalidHashError):
        return False


def unauthorized() -> HTTPException:
    return HTTPException(401, headers={"WWW-Authenticate": "Bearer"})


class TokenCodec:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.private: Ed25519PrivateKey | None = None
        self.public: dict[str, Ed25519PublicKey] = {}
        for kid, pem in settings.auth_verification_keys.items():
            key = serialization.load_pem_public_key(pem.encode())
            if not isinstance(key, Ed25519PublicKey):
                raise ValueError("Auth requires Ed25519 keys")
            self.public[kid] = key
        if settings.auth_signing_key:
            private = serialization.load_pem_private_key(
                settings.auth_signing_key.get_secret_value().encode(), password=None
            )
            if not isinstance(private, Ed25519PrivateKey):
                raise ValueError("Auth requires an Ed25519 signing key")
            active = private.public_key()
            existing = self.public.get(settings.auth_signing_kid)
            if existing and existing.public_bytes_raw() != active.public_bytes_raw():
                raise ValueError("Signing key ID conflicts with the verification key ring")
            self.private = private
            self.public[settings.auth_signing_kid] = active

    def issue(self, user_id: UUID, family: UUID, version: int, now: datetime) -> str:
        if self.private is None:
            raise HTTPException(503)
        return jwt.encode(
            {
                "sub": str(user_id),
                "sid": str(family),
                "ver": version,
                "iss": self.settings.auth_issuer,
                "aud": self.settings.auth_audience,
                "iat": now,
                "nbf": now,
                "exp": now + timedelta(seconds=ACCESS_SECONDS),
                "jti": str(uuid4()),
                "type": "access",
            },
            self.private,
            algorithm="EdDSA",
            headers={"kid": self.settings.auth_signing_kid, "typ": "JWT"},
        )

    def decode(self, token: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "EdDSA" or header.get("typ") != "JWT":
                raise unauthorized()
            key = self.public.get(header.get("kid", ""))
            if key is None:
                raise unauthorized()
            payload: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=["EdDSA"],
                issuer=self.settings.auth_issuer,
                audience=self.settings.auth_audience,
                options={
                    "require": [
                        "exp",
                        "iat",
                        "nbf",
                        "iss",
                        "aud",
                        "sub",
                        "sid",
                        "ver",
                        "jti",
                        "type",
                    ]
                },
            )
            if (
                payload["type"] != "access"
                or type(payload["ver"]) is not int
                or type(payload["exp"]) is not int
                or type(payload["iat"]) is not int
                or not 0 < payload["exp"] - payload["iat"] <= ACCESS_SECONDS
            ):
                raise unauthorized()
            UUID(payload["sub"])
            UUID(payload["sid"])
            return payload
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, AttributeError):
            raise unauthorized() from None


def utcnow() -> datetime:
    return datetime.now(UTC)


def is_expired(value: datetime, now: datetime) -> bool:
    # SQLite fixtures do not retain timezone info; Postgres uses timestamptz.
    return (value if value.tzinfo else value.replace(tzinfo=UTC)) <= now
