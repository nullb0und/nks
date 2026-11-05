"""Transactional account operations. All mutations for an existing user lock that user first."""

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from gateway.config import Settings

from .crypto import (
    ACCESS_SECONDS,
    DUMMY_HASH,
    PASSWORD_HASHER,
    REFRESH_DAYS,
    TokenCodec,
    check_password_strength,
    hash_password,
    is_expired,
    token_hash,
    unauthorized,
    utcnow,
    verify_password,
)
from .models import ActionToken, AuthAudit, AuthRateBucket, RefreshToken, User
from .schemas import TokenPair, UserInfo


class AuthService:
    def __init__(self, settings: Settings, engine: Engine):
        self.settings = settings
        self.sessions = sessionmaker(engine, expire_on_commit=False)
        self.codec = TokenCodec(settings)

    def require_configured(self) -> None:
        if self.codec.private is None or not self.settings.auth_pepper:
            raise HTTPException(503)

    def rate_limit(self, operation: str, ip: str, email: str) -> None:
        self.require_configured()
        assert self.settings.auth_pepper is not None
        secret = self.settings.auth_pepper.get_secret_value().encode()
        keys = [
            (
                hmac.new(
                    secret, f"{operation}:{kind}:{value}".encode(), hashlib.sha256
                ).hexdigest(),
                limit,
            )
            for kind, value, limit in (
                ("ip", ip, self.settings.auth_ip_limit),
                ("account", email, self.settings.auth_account_limit),
            )
        ]
        now = int(utcnow().timestamp())
        denied = False
        with self.sessions.begin() as session:
            for key, limit in keys:
                # ON CONFLICT + row locks work across processes, not just within one worker.
                session.execute(
                    insert(AuthRateBucket)
                    .values(key=key, window_start=now, count=0)
                    .on_conflict_do_nothing(index_elements=["key"])
                )
                bucket = session.scalars(
                    select(AuthRateBucket).where(AuthRateBucket.key == key).with_for_update()
                ).one()
                if now >= bucket.window_start + self.settings.auth_rate_window_seconds:
                    bucket.window_start, bucket.count = now, 0
                bucket.count = min(bucket.count + 1, limit + 1)
                denied |= bucket.count > limit
                if denied:
                    # The fixed IP-then-account lock order is deadlock-free. Reject
                    # an exhausted IP before an attacker can create arbitrary account keys.
                    break
        if denied:
            raise HTTPException(
                429, headers={"Retry-After": str(self.settings.auth_rate_window_seconds)}
            )

    @staticmethod
    def audit(session: Session, event: str, user: User | None, family: UUID | None = None) -> None:
        session.add(
            AuthAudit(
                event=event,
                user_id=user.id if user else None,
                family_id=family,
                created_at=utcnow(),
            )
        )

    @staticmethod
    def action(
        session: Session,
        user: User,
        purpose: str,
        now: datetime,
        pending_password_hash: str | None = None,
    ) -> str:
        # A new request invalidates the previous code for the same purpose.
        session.execute(
            update(ActionToken)
            .where(
                ActionToken.user_id == user.id,
                ActionToken.purpose == purpose,
                ActionToken.used_at.is_(None),
            )
            .values(used_at=now, pending_password_hash=None)
        )
        raw = secrets.token_urlsafe(32)
        session.add(
            ActionToken(
                user_id=user.id,
                purpose=purpose,
                token_hash=token_hash(raw),
                pending_password_hash=pending_password_hash,
                expires_at=now + timedelta(minutes=30 if purpose == "reset" else 1440),
            )
        )
        return raw

    def register(self, email: str, password: str, invite: str) -> str | None:
        self.require_configured()
        check_password_strength(password, email)
        encoded = hash_password(password)
        if self.settings.registration_invite_required:
            assert self.settings.registration_invite_code is not None
            if not secrets.compare_digest(
                token_hash(invite),
                token_hash(self.settings.registration_invite_code.get_secret_value()),
            ):
                raise HTTPException(400)
        now = utcnow()
        with self.sessions.begin() as session:
            # A concurrent duplicate registration must produce the same response.
            session.execute(
                insert(User)
                .values(
                    id=uuid4(),
                    email=email,
                    password_hash=encoded,
                    email_verified=False,
                    status="active",
                    created_at=now,
                    auth_version=0,
                    failed_logins=0,
                )
                .on_conflict_do_nothing(index_elements=["email"])
            )
            user = session.scalars(select(User).where(User.email == email).with_for_update()).one()
            if user.email_verified or user.status != "active":
                return None
            # Promote only the password belonging to the actual emailed code. A
            # duplicate signup must never activate a pre-registered attacker's hash.
            return self.action(session, user, "verify", now, pending_password_hash=encoded)

    def request_reset(self, email: str) -> str | None:
        self.require_configured()
        with self.sessions.begin() as session:
            user = session.scalars(
                select(User).where(User.email == email).with_for_update()
            ).first()
            if user is None or user.status != "active" or not user.email_verified:
                return None
            return self.action(session, user, "reset", utcnow())

    def confirm_action(self, raw: str, purpose: str, password: str | None = None) -> None:
        self.require_configured()
        encoded = None
        if password is not None:
            # Unauthenticated junk codes must not consume Argon2 memory/CPU.
            with self.sessions() as session:
                eligible = session.scalar(
                    select(ActionToken.id)
                    .join(User, User.id == ActionToken.user_id)
                    .where(
                        ActionToken.token_hash == token_hash(raw),
                        ActionToken.purpose == purpose,
                        ActionToken.used_at.is_(None),
                        ActionToken.expires_at > utcnow(),
                        User.status == "active",
                        User.email_verified.is_(True),
                    )
                    .limit(1)
                )
                if eligible is None:
                    raise HTTPException(400)
            check_password_strength(password)
            encoded = hash_password(password)
        with self.sessions.begin() as session:
            user_id = session.scalar(
                select(ActionToken.user_id).where(
                    ActionToken.token_hash == token_hash(raw),
                    ActionToken.purpose == purpose,
                )
            )
            if user_id is None:
                raise HTTPException(400)
            user = session.get(User, user_id, with_for_update=True)
            token = session.scalars(
                select(ActionToken)
                .where(
                    ActionToken.token_hash == token_hash(raw),
                    ActionToken.purpose == purpose,
                )
                .with_for_update()
            ).one()
            now = utcnow()
            if (
                user is None
                or user.status != "active"
                or token.used_at is not None
                or is_expired(token.expires_at, now)
            ):
                raise HTTPException(400)
            token.used_at = now
            if purpose == "verify":
                if user.email_verified or token.pending_password_hash is None:
                    raise HTTPException(400)
                user.password_hash = token.pending_password_hash
                token.pending_password_hash = None
                user.email_verified = True
            else:
                assert encoded is not None
                user.password_hash = encoded
                user.auth_version += 1
                user.failed_logins, user.locked_until = 0, None
                session.execute(
                    update(RefreshToken)
                    .where(
                        RefreshToken.user_id == user.id,
                        RefreshToken.revoked_at.is_(None),
                    )
                    .values(revoked_at=now)
                )
                session.execute(
                    update(ActionToken)
                    .where(
                        ActionToken.user_id == user.id,
                        ActionToken.used_at.is_(None),
                    )
                    .values(used_at=now, pending_password_hash=None)
                )

    def new_pair(
        self,
        session: Session,
        user: User,
        family: UUID,
        device: str | None,
        now: datetime,
        expires_at: datetime | None = None,
    ) -> tuple[TokenPair, RefreshToken]:
        raw = secrets.token_urlsafe(32)
        refresh = RefreshToken(
            id=uuid4(),
            user_id=user.id,
            family_id=family,
            token_hash=token_hash(raw),
            device_name=device,
            expires_at=expires_at or now + timedelta(days=REFRESH_DAYS),
        )
        session.add(refresh)
        return TokenPair(
            access_token=self.codec.issue(user.id, family, user.auth_version, now),
            refresh_token=raw,
            expires_in=ACCESS_SECONDS,
        ), refresh

    def login(self, email: str, password: str, device: str | None) -> TokenPair:
        self.require_configured()
        pair = None
        with self.sessions.begin() as session:
            user = session.scalars(
                select(User).where(User.email == email).with_for_update()
            ).first()
            # Unknown, locked, disabled and unverified accounts still pay one Argon2 verification.
            matches = verify_password(user.password_hash if user else DUMMY_HASH, password)
            now = utcnow()
            locked = (
                user is not None
                and user.locked_until is not None
                and not is_expired(user.locked_until, now)
            )
            if (
                user is not None
                and matches
                and not locked
                and user.email_verified
                and (user.status == "active")
            ):
                user.failed_logins, user.locked_until = 0, None
                if PASSWORD_HASHER.check_needs_rehash(user.password_hash):
                    user.password_hash = hash_password(password)
                family = uuid4()
                pair, _ = self.new_pair(session, user, family, device, now)
                self.audit(session, "login", user, family)
            else:
                if user is not None and not locked:
                    if user.locked_until is not None:
                        user.failed_logins, user.locked_until = 0, None
                    user.failed_logins += 1
                    if user.failed_logins >= self.settings.auth_lockout_failures:
                        user.locked_until = now + timedelta(
                            seconds=self.settings.auth_lockout_seconds
                        )
                self.audit(session, "login_failed", user)
        # Raise only AFTER commit: failure counters and security events must persist.
        if pair is None:
            raise unauthorized()
        return pair

    def refresh(self, raw: str, *, logout: bool = False) -> TokenPair | None:
        self.require_configured()
        pair = None
        accepted = False
        with self.sessions.begin() as session:
            user_id = session.scalar(
                select(RefreshToken.user_id).where(RefreshToken.token_hash == token_hash(raw))
            )
            if user_id is None:
                raise unauthorized()
            # The common user lock serializes rotations, revocations, login and password reset.
            user = session.get(User, user_id, with_for_update=True)
            token = session.scalars(
                select(RefreshToken)
                .where(RefreshToken.token_hash == token_hash(raw))
                .with_for_update()
            ).one()
            now = utcnow()
            if token.revoked_at is not None or logout:
                session.execute(
                    update(RefreshToken)
                    .where(
                        RefreshToken.user_id == user_id,
                        RefreshToken.family_id == token.family_id,
                        RefreshToken.revoked_at.is_(None),
                    )
                    .values(revoked_at=now)
                )
                if token.replaced_by is not None and token.revoked_at is not None:
                    self.audit(session, "refresh_reuse_detected", user, token.family_id)
                accepted = logout
            elif (
                user
                and user.status == "active"
                and user.email_verified
                and not is_expired(token.expires_at, now)
            ):
                pair, replacement = self.new_pair(
                    session, user, token.family_id, token.device_name, now, token.expires_at
                )
                session.flush()  # Self-FK target must exist before replacing the old token.
                token.revoked_at, token.replaced_by = now, replacement.id
                accepted = True
        if not accepted:
            raise unauthorized()
        return pair

    def current_user(self, raw: str) -> UserInfo:
        claims = self.codec.decode(raw)
        now = utcnow()
        with self.sessions() as session:
            user = session.get(User, UUID(claims["sub"]))
            if (
                user is None
                or not user.email_verified
                or user.status != "active"
                or user.auth_version != claims["ver"]
            ):
                raise unauthorized()
            # Logout and family compromise invalidate that family's access tokens immediately.
            active = session.scalar(
                select(RefreshToken.id)
                .where(
                    RefreshToken.user_id == user.id,
                    RefreshToken.family_id == UUID(claims["sid"]),
                    RefreshToken.revoked_at.is_(None),
                    RefreshToken.expires_at > now,
                )
                .limit(1)
            )
            if active is None:
                raise unauthorized()
            return UserInfo.model_validate(user)
