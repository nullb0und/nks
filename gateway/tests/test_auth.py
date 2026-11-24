"""SA-18 flows run on SQLite by default and on real migrated Postgres in Gateway CI."""

import logging
import os
import secrets
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import jwt
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from gateway.api.app import create_app
from gateway.auth import crypto
from gateway.auth.crypto import PASSWORD_HASHER, TokenCodec, token_hash, utcnow
from gateway.auth.models import ActionToken, AuthAudit, AuthRateBucket, RefreshToken, User
from gateway.auth.schemas import RegisterRequest
from gateway.auth.service import AuthService
from gateway.config import Settings
from gateway.db import Base, Database
from pydantic import SecretStr
from sqlalchemy import create_engine, delete, event, select, update
from sqlalchemy.engine import make_url

EMAIL = "person@example.com"
PASSWORD = "Cobalt!narrow8-Velvet-harbor"
NEW_PASSWORD = "Orbit5!marble-cedar-Falcon"


@pytest.mark.parametrize("required", [False, True])
def test_public_auth_config_only_exposes_invite_requirement(required: bool) -> None:
    settings = Settings(
        registration_invite_required=required, registration_invite_code=SecretStr("fixture")
    )
    with TestClient(create_app(settings)) as client:
        response = client.get("/v1/auth/config")
        assert response.status_code == 200
        assert response.json() == {"invite_required": required}


def private_pem(key: Ed25519PrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def public_pem(key: Ed25519PrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


class Inbox:
    def __init__(self) -> None:
        self.messages: list[tuple[str, str, str]] = []

    def send(self, email: str, purpose: str, token: str) -> None:
        self.messages.append((email, purpose, token))


class Harness:
    def __init__(self, client: TestClient, auth: AuthService, inbox: Inbox):
        self.client, self.auth, self.inbox = client, auth, inbox

    def register(self, email: str = EMAIL, **extra: Any) -> str:
        response = self.client.post(
            "/v1/auth/register",
            json={
                "email": email,
                "password": PASSWORD,
                **extra,
            },
        )
        assert response.status_code == 202, response.text
        return self.inbox.messages[-1][2]

    def verified(self) -> None:
        token = self.register()
        assert self.client.post("/v1/auth/verify-email", json={"token": token}).status_code == 204

    def login(self, **extra: Any) -> dict[str, Any]:
        response = self.client.post(
            "/v1/auth/login",
            json={
                "email": EMAIL,
                "password": PASSWORD,
                "device_name": "test device",
                **extra,
            },
        )
        assert response.status_code == 200, response.text
        pair: dict[str, Any] = response.json()
        return pair

    def me(self, pair: dict[str, Any]) -> int:
        return self.client.get(
            "/v1/me", headers={"Authorization": f"Bearer {pair['access_token']}"}
        ).status_code


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.docker)])
def harness(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Harness]:
    settings = Settings(
        environment="test",
        auth_signing_key=SecretStr(private_pem(Ed25519PrivateKey.generate())),
        auth_signing_kid="test-active",
        auth_pepper=SecretStr("test-only-" + "p" * 32),
        auth_ip_limit=1000,
        auth_account_limit=100,
    )
    if request.param == "postgres":
        url = os.environ.get("SAW_GATEWAY_TEST_DATABASE_URL")
        if not url:
            pytest.skip("Set SAW_GATEWAY_TEST_DATABASE_URL to a disposable Postgres *_test DB")
        if not (make_url(url).database or "").endswith("_test"):
            pytest.fail("Refusing destructive auth tests against a non-test database")
        settings = settings.model_copy(update={"database_url": SecretStr(url)})
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("SAW_GATEWAY_DATABASE_URL", url)
            patch.setenv("SAW_GATEWAY_ENVIRONMENT", "test")
            command.upgrade(
                Config(str(Path(__file__).resolve().parents[1] / "alembic.ini")), "head"
            )
        database = Database(settings)
    else:
        database = object.__new__(Database)
        database.timeout = 3
        database.engine = create_engine(
            f"sqlite:///{tmp_path / 'auth.db'}",
            connect_args={"check_same_thread": False},
            hide_parameters=True,
        )

        @event.listens_for(database.engine, "connect")
        def foreign_keys(connection: Any, record: Any) -> None:
            connection.execute("PRAGMA foreign_keys=ON")

        Base.metadata.create_all(database.engine)
    # Clear only the explicit disposable test DB; retain migration state.
    with database.engine.begin() as connection:
        connection.execute(update(RefreshToken).values(replaced_by=None))
        for model in (AuthAudit, AuthRateBucket, ActionToken, RefreshToken, User):
            connection.execute(delete(model))
    inbox = Inbox()
    app = create_app(settings, database=database, mailer=inbox)
    with TestClient(app) as client:
        yield Harness(client, app.state.auth, inbox)


def test_register_verify_login_me_logout_and_hash_only_storage(harness: Harness) -> None:
    h = harness
    verification = h.register(email="Person@EXAMPLE.COM")
    assert (
        h.client.post(
            "/v1/auth/login",
            json={
                "email": EMAIL,
                "password": PASSWORD,
            },
        ).status_code
        == 401
    )
    assert h.client.post("/v1/auth/verify-email", json={"token": verification}).status_code == 204
    assert h.client.post("/v1/auth/verify-email", json={"token": verification}).status_code == 400
    pair = h.login()
    assert pair["expires_in"] == 900 and pair["token_type"] == "Bearer"
    assert jwt.get_unverified_header(pair["access_token"])["kid"] == "test-active"
    assert h.me(pair) == 200
    assert (
        h.client.get("/v1/me", headers={"Authorization": f"Bearer {pair['access_token']}"}).json()[
            "email"
        ]
        == EMAIL
    )
    assert (
        h.client.post(
            "/v1/chat",
            headers={"Authorization": f"Bearer {pair['access_token']}"},
            json={
                "provider": "openai",
                "model": "test",
                "messages": [{"role": "user", "content": "test"}],
            },
        ).status_code
        == 501
    )
    with h.auth.sessions() as session:
        user = session.scalars(select(User)).one()
        assert user.password_hash.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
        assert PASSWORD_HASHER.verify(user.password_hash, PASSWORD)
        refresh = session.scalars(select(RefreshToken)).one()
        assert refresh.token_hash == token_hash(pair["refresh_token"])
        assert (refresh.expires_at.replace(tzinfo=utcnow().tzinfo) - utcnow()).days == 29
        action = session.scalars(select(ActionToken)).one()
        assert action.token_hash == token_hash(verification)
        assert session.scalars(select(AuthAudit.event)).all() == ["login_failed", "login"]
    assert (
        h.client.post("/v1/auth/logout", json={"refresh_token": pair["refresh_token"]}).status_code
        == 204
    )
    assert h.me(pair) == 401
    assert (
        h.client.post("/v1/auth/refresh", json={"refresh_token": pair["refresh_token"]}).status_code
        == 401
    )


def test_all_versioned_routes_require_auth_including_future_routes(harness: Harness) -> None:
    app = harness.client.app
    assert isinstance(app, FastAPI)

    @app.get("/v1/future")
    def future() -> dict[str, bool]:
        return {"ok": True}

    for method, path, body in (
        ("GET", "/v1/me", None),
        ("GET", "/v1/future", None),
        (
            "POST",
            "/v1/chat",
            {"provider": "openai", "model": "x", "messages": [{"role": "user", "content": "x"}]},
        ),
    ):
        for token in (None, "invalid", "Bearer invalid", "Basic abc", "Bearer " + "a" * 4097):
            response = harness.client.request(
                method,
                path,
                json=body,
                headers={"Authorization": token} if token else {},
            )
            assert response.status_code == 401
            assert response.headers["www-authenticate"] == "Bearer"


def test_rotation_and_reuse_revokes_only_the_compromised_family(harness: Harness) -> None:
    h = harness
    h.verified()
    first, other_device = h.login(), h.login()
    response = h.client.post("/v1/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert response.status_code == 200
    second = response.json()
    assert second["refresh_token"] != first["refresh_token"] and h.me(second) == 200
    assert (
        h.client.post(
            "/v1/auth/refresh", json={"refresh_token": first["refresh_token"]}
        ).status_code
        == 401
    )
    assert h.me(first) == h.me(second) == 401
    assert h.me(other_device) == 200
    assert (
        h.client.post(
            "/v1/auth/refresh", json={"refresh_token": second["refresh_token"]}
        ).status_code
        == 401
    )
    with h.auth.sessions() as session:
        assert "refresh_reuse_detected" in session.scalars(select(AuthAudit.event)).all()
        tokens = session.scalars(select(RefreshToken)).all()
        assert sum(token.revoked_at is None for token in tokens) == 1


def test_password_reset_end_to_end_revokes_all_sessions(harness: Harness) -> None:
    h = harness
    h.verified()
    first, second = h.login(), h.login()
    known = h.client.post("/v1/auth/password-reset/request", json={"email": EMAIL})
    code = h.inbox.messages[-1][2]
    unknown = h.client.post("/v1/auth/password-reset/request", json={"email": "absent@example.com"})
    assert known.status_code == unknown.status_code == 202 and known.json() == unknown.json()
    assert h.client.post("/v1/auth/verify-email", json={"token": code}).status_code == 400
    payload = {"token": code, "password": NEW_PASSWORD}
    assert h.client.post("/v1/auth/password-reset/confirm", json=payload).status_code == 204
    assert h.client.post("/v1/auth/password-reset/confirm", json=payload).status_code == 400
    assert h.me(first) == h.me(second) == 401
    assert (
        h.client.post(
            "/v1/auth/refresh", json={"refresh_token": first["refresh_token"]}
        ).status_code
        == 401
    )
    assert (
        h.client.post("/v1/auth/login", json={"email": EMAIL, "password": PASSWORD}).status_code
        == 401
    )
    assert h.me(h.login(password=NEW_PASSWORD)) == 200


def test_expired_access_action_and_refresh_tokens(harness: Harness) -> None:
    h = harness
    code = h.register()
    with h.auth.sessions.begin() as session:
        session.execute(update(ActionToken).values(expires_at=utcnow() - timedelta(seconds=1)))
    assert h.client.post("/v1/auth/verify-email", json={"token": code}).status_code == 400
    h.verified()
    pair = h.login()
    claims = h.auth.codec.decode(pair["access_token"])
    claims.update(
        iat=int((utcnow() - timedelta(hours=1)).timestamp()),
        exp=int((utcnow() - timedelta(minutes=45)).timestamp()),
        nbf=0,
    )
    assert h.auth.codec.private is not None
    expired = jwt.encode(
        claims, h.auth.codec.private, algorithm="EdDSA", headers={"kid": "test-active"}
    )
    assert h.me({"access_token": expired}) == 401
    with h.auth.sessions.begin() as session:
        session.execute(update(RefreshToken).values(expires_at=utcnow() - timedelta(seconds=1)))
    assert (
        h.client.post("/v1/auth/refresh", json={"refresh_token": pair["refresh_token"]}).status_code
        == 401
    )


def test_unknown_accounts_and_disabled_users_have_same_login_failure(harness: Harness) -> None:
    h = harness
    h.verified()
    failures = [
        h.client.post("/v1/auth/login", json=body)
        for body in (
            {"email": EMAIL, "password": "wrong-password"},
            {"email": "absent@example.com", "password": PASSWORD},
        )
    ]
    pair = h.login()
    with h.auth.sessions.begin() as session:
        session.execute(update(User).values(status="disabled"))
    failures.append(h.client.post("/v1/auth/login", json={"email": EMAIL, "password": PASSWORD}))
    assert all(r.status_code == 401 and r.json() == failures[0].json() for r in failures)
    assert h.me(pair) == 401


def test_temporary_lockout_expires(harness: Harness) -> None:
    h = harness
    h.verified()
    for _ in range(h.auth.settings.auth_lockout_failures):
        assert (
            h.client.post(
                "/v1/auth/login", json={"email": EMAIL, "password": "incorrect"}
            ).status_code
            == 401
        )
    assert (
        h.client.post("/v1/auth/login", json={"email": EMAIL, "password": PASSWORD}).status_code
        == 401
    )
    with h.auth.sessions.begin() as session:
        user = session.scalars(select(User)).one()
        assert user.locked_until is not None
        user.locked_until = utcnow() - timedelta(seconds=1)
    assert h.me(h.login()) == 200


@pytest.mark.parametrize("operation", ["register", "login", "password-reset/request"])
def test_rate_limits_per_ip_and_per_account(harness: Harness, operation: str) -> None:
    h = harness
    h.auth.settings = h.auth.settings.model_copy(
        update={"auth_ip_limit": 2, "auth_account_limit": 1}
    )
    body = {
        "email": EMAIL,
        **({"password": PASSWORD} if operation != "password-reset/request" else {}),
    }
    path = "/v1/auth/" + operation
    assert h.client.post(path, json=body).status_code in {202, 401}
    # A new IP cannot evade the account limit; X-Forwarded-For is ignored by ASGI tests.
    with TestClient(h.client.app, client=("198.51.100.2", 123)) as alternate:
        response = alternate.post(path, json=body)
        assert response.status_code == 429 and response.headers["retry-after"] == "300"
    assert h.client.post(path, json={**body, "email": "other@example.com"}).status_code in {
        202,
        401,
    }
    assert h.client.post(path, json={**body, "email": "third@example.com"}).status_code == 429
    with h.auth.sessions.begin() as session:
        session.execute(update(AuthRateBucket).values(window_start=0))
        buckets = session.scalars(select(AuthRateBucket)).all()
        assert all(EMAIL not in b.key and len(b.key) == 64 for b in buckets)
    assert h.client.post(path, json=body).status_code in {202, 401}


def test_closed_beta_and_duplicate_registration(harness: Harness) -> None:
    h = harness
    h.auth.settings = h.auth.settings.model_copy(
        update={
            "registration_invite_required": True,
            "registration_invite_code": SecretStr("beta-secret"),
        }
    )
    assert (
        h.client.post(
            "/v1/auth/register",
            json={
                "email": EMAIL,
                "password": PASSWORD,
                "invite_code": "wrong",
            },
        ).status_code
        == 400
    )
    code = h.register(invite_code="beta-secret")
    assert h.client.post("/v1/auth/verify-email", json={"token": code}).status_code == 204
    assert (
        h.client.post(
            "/v1/auth/register",
            json={
                "email": EMAIL,
                "password": NEW_PASSWORD,
                "invite_code": "beta-secret",
            },
        ).status_code
        == 202
    )
    assert h.me(h.login()) == 200  # Duplicate registration never replaces the original password.


@pytest.mark.parametrize("password", ["short", "password123456789", "a" * 128, "x" * 129])
def test_weak_and_oversize_passwords_rejected_without_reflection(
    harness: Harness, password: str
) -> None:
    response = harness.client.post("/v1/auth/register", json={"email": EMAIL, "password": password})
    assert response.status_code == 422
    assert password not in response.text


def test_no_password_truncation_and_injection_cannot_authenticate(harness: Harness) -> None:
    h = harness
    password = PASSWORD * 3  # >72 characters: zxcvbn is bounded, Argon2 hashes the entire password.
    code = h.register(password=password)
    assert h.client.post("/v1/auth/verify-email", json={"token": code}).status_code == 204
    assert (
        h.client.post(
            "/v1/auth/login", json={"email": EMAIL, "password": password[:72]}
        ).status_code
        == 401
    )
    assert h.me(h.login(password=password)) == 200
    for email, injected in (
        ("' OR 1=1 --@example.com", "x"),
        (EMAIL, "' OR 1=1; DROP TABLE users;--"),
    ):
        assert h.client.post(
            "/v1/auth/login", json={"email": email, "password": injected}
        ).status_code in {401, 422}
    assert h.me(h.login(password=password)) == 200


def test_credentials_never_logged(harness: Harness, caplog: pytest.LogCaptureFixture) -> None:
    h = harness
    with caplog.at_level(logging.INFO, logger="gateway"):
        h.verified()
        pair = h.login()
        assert h.me(pair) == 200
        h.client.post("/v1/auth/login", json={"email": EMAIL, "password": "secret-canary-invalid"})
    assert all(
        value not in caplog.text
        for value in (
            EMAIL,
            PASSWORD,
            "secret-canary-invalid",
            pair["access_token"],
            pair["refresh_token"],
            h.inbox.messages[0][2],
        )
    )
    assert PASSWORD not in repr(RegisterRequest(email=EMAIL, password=SecretStr(PASSWORD)))


def test_concurrent_refresh_reuse_revokes_winning_token(harness: Harness) -> None:
    h = harness
    if h.auth.sessions.kw["bind"].dialect.name != "postgresql":
        pytest.skip("Row locking/concurrency must be tested against Postgres")
    h.verified()
    pair = h.login()

    def rotate() -> int:
        try:
            h.auth.refresh(pair["refresh_token"])
            return 200
        except HTTPException as error:
            return error.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _: rotate(), range(2))) == [200, 401]
    with h.auth.sessions() as session:
        assert all(token.revoked_at is not None for token in session.scalars(select(RefreshToken)))


def test_key_rotation_and_algorithm_confusion() -> None:
    old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    settings = Settings(
        environment="test",
        auth_signing_key=SecretStr(private_pem(old)),
        auth_signing_kid="old",
        auth_pepper=SecretStr("p" * 32),
    )
    old_codec = TokenCodec(settings)
    token = old_codec.issue(uuid4(), uuid4(), 0, utcnow())
    rotated = TokenCodec(
        settings.model_copy(
            update={
                "auth_signing_key": SecretStr(private_pem(new)),
                "auth_signing_kid": "new",
                "auth_verification_keys": {"old": public_pem(old)},
            }
        )
    )
    assert rotated.decode(token)["type"] == "access"
    assert jwt.get_unverified_header(rotated.issue(uuid4(), uuid4(), 0, utcnow()))["kid"] == "new"
    claims = rotated.decode(token)
    for bad in (
        jwt.encode(claims, "test-only-" + "h" * 32, algorithm="HS256", headers={"kid": "old"}),
        jwt.encode(claims, "", algorithm="none", headers={"kid": "old"}),
        jwt.encode(claims, old, algorithm="EdDSA", headers={"kid": "unknown"}),
        jwt.encode({**claims, "aud": "wrong"}, old, algorithm="EdDSA", headers={"kid": "old"}),
        jwt.encode({**claims, "type": "refresh"}, old, algorithm="EdDSA", headers={"kid": "old"}),
    ):
        with pytest.raises(HTTPException) as error:
            rotated.decode(bad)
        assert error.value.status_code == 401
    retired = TokenCodec(
        settings.model_copy(
            update={
                "auth_signing_key": SecretStr(private_pem(new)),
                "auth_signing_kid": "new",
            }
        )
    )
    with pytest.raises(HTTPException):
        retired.decode(token)


def test_dummy_hash_verification_and_constant_time_invites(
    harness: Harness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from gateway.auth import service

    h = harness
    seen: list[str] = []
    original = crypto.verify_password

    def verify(encoded: str, password: str) -> bool:
        seen.append(encoded)
        return original(encoded, password)

    monkeypatch.setattr(service, "verify_password", verify)
    h.client.post("/v1/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert seen == [crypto.DUMMY_HASH]
    comparisons: list[tuple[str, str]] = []
    compare = secrets.compare_digest

    def checked(a: str, b: str) -> bool:
        comparisons.append((a, b))
        return compare(a, b)

    monkeypatch.setattr(secrets, "compare_digest", checked)
    h.auth.settings = h.auth.settings.model_copy(
        update={
            "registration_invite_required": True,
            "registration_invite_code": SecretStr("invite"),
        }
    )
    h.client.post(
        "/v1/auth/register", json={"email": EMAIL, "password": PASSWORD, "invite_code": "bad"}
    )
    assert comparisons and len(comparisons[-1][0]) == len(comparisons[-1][1]) == 64


def test_missing_secrets_fail_closed() -> None:
    with TestClient(create_app(Settings(environment="test"))) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/v1/me").status_code == 401
        assert (
            client.post("/v1/auth/login", json={"email": EMAIL, "password": PASSWORD}).status_code
            == 503
        )


def test_new_action_code_invalidates_previous_and_reset_expiry(harness: Harness) -> None:
    h = harness
    first, second = h.register(), h.register()
    assert first != second
    assert h.client.post("/v1/auth/verify-email", json={"token": first}).status_code == 400
    assert h.client.post("/v1/auth/verify-email", json={"token": second}).status_code == 204
    codes: list[str] = []
    for _ in range(2):
        assert (
            h.client.post("/v1/auth/password-reset/request", json={"email": EMAIL}).status_code
            == 202
        )
        codes.append(h.inbox.messages[-1][2])
    assert (
        h.client.post(
            "/v1/auth/password-reset/confirm",
            json={
                "token": codes[0],
                "password": NEW_PASSWORD,
            },
        ).status_code
        == 400
    )
    with h.auth.sessions.begin() as session:
        session.execute(
            update(ActionToken)
            .where(ActionToken.purpose == "reset")
            .values(expires_at=utcnow() - timedelta(seconds=1))
        )
    assert (
        h.client.post(
            "/v1/auth/password-reset/confirm",
            json={
                "token": codes[1],
                "password": NEW_PASSWORD,
            },
        ).status_code
        == 400
    )
    assert h.me(h.login()) == 200


def test_rotation_does_not_extend_absolute_family_expiry(harness: Harness) -> None:
    h = harness
    h.verified()
    pair = h.login()
    with h.auth.sessions() as session:
        before = session.scalars(select(RefreshToken)).one().expires_at
    assert (
        h.client.post("/v1/auth/refresh", json={"refresh_token": pair["refresh_token"]}).status_code
        == 200
    )
    with h.auth.sessions() as session:
        assert all(token.expires_at == before for token in session.scalars(select(RefreshToken)))


def test_concurrent_rate_limits_are_atomic(harness: Harness) -> None:
    h = harness
    if h.auth.sessions.kw["bind"].dialect.name != "postgresql":
        pytest.skip("Atomic concurrent limits must be tested against Postgres")
    h.auth.settings = h.auth.settings.model_copy(update={"auth_ip_limit": 3})

    def attempt(index: int) -> int:
        try:
            h.auth.rate_limit("login", "192.0.2.1", f"person{index}@example.com")
            return 200
        except HTTPException as error:
            return error.status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))
    assert results.count(200) == 3 and results.count(429) == 5


def test_alembic_schema_matches_auth_models(harness: Harness) -> None:
    engine = harness.auth.sessions.kw["bind"]
    if engine.dialect.name != "postgresql":
        pytest.skip("Verify the actual Postgres migration schema")
    with engine.connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []


def test_email_confirmation_activates_only_its_registration_password(harness: Harness) -> None:
    h = harness
    attacker_code = h.register(password=NEW_PASSWORD)
    owner_code = h.register(password=PASSWORD)
    assert h.client.post("/v1/auth/verify-email", json={"token": attacker_code}).status_code == 400
    assert h.client.post("/v1/auth/verify-email", json={"token": owner_code}).status_code == 204
    assert (
        h.client.post(
            "/v1/auth/login",
            json={
                "email": EMAIL,
                "password": NEW_PASSWORD,
            },
        ).status_code
        == 401
    )
    assert h.me(h.login()) == 200
    with h.auth.sessions() as session:
        assert all(t.pending_password_hash is None for t in session.scalars(select(ActionToken)))


def test_pending_signup_cannot_overwrite_a_different_email_code(harness: Harness) -> None:
    h = harness
    owner_code = h.register(password=PASSWORD)
    attacker_code = h.register(password=NEW_PASSWORD)
    # An intervening signup can invalidate a code, but cannot activate its own hash with that code.
    assert h.client.post("/v1/auth/verify-email", json={"token": owner_code}).status_code == 400
    with h.auth.sessions() as session:
        assert not session.scalars(select(User)).one().email_verified
    owner_code = h.register(password=PASSWORD)
    assert h.client.post("/v1/auth/verify-email", json={"token": owner_code}).status_code == 204
    assert h.client.post("/v1/auth/verify-email", json={"token": attacker_code}).status_code == 400
    assert h.me(h.login()) == 200


def test_mounted_gateway_preserves_auth_boundary(harness: Harness) -> None:
    h = harness
    parent = FastAPI()
    parent.mount("/gateway", h.client.app)
    with TestClient(parent) as mounted:
        assert (
            mounted.post(
                "/gateway/v1/chat",
                json={
                    "provider": "openai",
                    "model": "stub",
                    "messages": [{"role": "user", "content": "x"}],
                },
            ).status_code
            == 401
        )
        assert mounted.get("/gateway/v1/me").status_code == 401
        assert (
            mounted.post(
                "/gateway/v1/auth/password-reset/request",
                json={
                    "email": EMAIL,
                },
            ).status_code
            == 202
        )


def test_invalid_reset_code_never_consumes_argon2(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    from gateway.auth import service

    def forbidden_hash(password: str) -> str:
        pytest.fail("Invalid reset codes must be rejected before expensive password hashing")

    monkeypatch.setattr(service, "hash_password", forbidden_hash)
    h = harness
    h.auth.settings = h.auth.settings.model_copy(update={"auth_ip_limit": 2})
    for _ in range(2):
        assert (
            h.client.post(
                "/v1/auth/password-reset/confirm",
                json={
                    "token": "A" * 43,
                    "password": NEW_PASSWORD,
                },
            ).status_code
            == 400
        )
    assert (
        h.client.post(
            "/v1/auth/password-reset/confirm",
            json={
                "token": "B" * 43,
                "password": NEW_PASSWORD,
            },
        ).status_code
        == 429
    )


def test_denied_ip_does_not_allocate_unbounded_account_buckets(harness: Harness) -> None:
    h = harness
    h.auth.settings = h.auth.settings.model_copy(update={"auth_ip_limit": 1})
    for index in range(8):
        response = h.client.post(
            "/v1/auth/password-reset/request",
            json={
                "email": f"different{index}@example.com",
            },
        )
        assert response.status_code == (202 if index == 0 else 429)
    with h.auth.sessions() as session:
        assert len(session.scalars(select(AuthRateBucket)).all()) == 2
