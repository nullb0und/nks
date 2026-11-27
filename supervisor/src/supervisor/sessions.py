"""In-memory lifecycle for a single supervisor process."""

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from threading import RLock
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class SessionState(StrEnum):
    CREATED = "created"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPED = "stopped"


class Session(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: UUID
    state: SessionState
    created_at: datetime
    updated_at: datetime
    project_root: str | None = None


class CreatedSession(Session):
    # Disclosed once to the authenticated control client, never to list/get callers.
    runtime_token: str = Field(repr=False)
    runtime_port: int | None = None


class SessionNotFound(LookupError):
    pass


class SessionConflict(ValueError):
    pass


@dataclass
class _Entry:
    session: Session
    token_hash: bytes = field(repr=False)
    failed_attempts: int = 0


class SessionManager:
    """Reserve the only slot at creation; release it only on stop/shutdown.

    Immutable snapshots and a lock keep competing HTTP calls from creating two
    live sessions. Multiple worker processes are deliberately unsupported.
    """

    def __init__(self) -> None:
        self._lock = RLock()
        self._sessions: dict[UUID, _Entry] = {}
        self._active: UUID | None = None
        self._closed = False

    def create(self, project_root: str | None = None) -> CreatedSession:
        with self._lock:
            if self._closed or self._active is not None:
                raise SessionConflict("A session already occupies the supervisor")
            now = datetime.now(UTC)
            session = Session(
                id=uuid4(),
                state=SessionState.CREATED,
                created_at=now,
                updated_at=now,
                project_root=project_root,
            )
            token = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
            self._sessions[session.id] = _Entry(session, hashlib.sha256(token.encode()).digest())
            self._active = session.id
            return CreatedSession(**session.model_dump(), runtime_token=token)

    def get(self, session_id: UUID) -> Session:
        with self._lock:
            return self._entry(session_id).session

    def list(self) -> list[Session]:
        with self._lock:
            return [entry.session for entry in self._sessions.values()]

    def active(self) -> Session | None:
        with self._lock:
            return self._entry(self._active).session if self._active is not None else None

    def transition(self, session_id: UUID, action: str) -> Session:
        with self._lock:
            entry = self._entry(session_id)
            state = entry.session.state
            targets = {
                "start": (SessionState.RUNNING, {SessionState.CREATED, SessionState.RUNNING}),
                "pause": (SessionState.PAUSED, {SessionState.RUNNING, SessionState.PAUSED}),
                "resume": (SessionState.RUNNING, {SessionState.PAUSED, SessionState.RUNNING}),
                "stop": (SessionState.STOPPED, set(SessionState)),
            }
            if action not in targets:
                raise SessionConflict("Unknown session operation")
            target, allowed = targets[action]
            if state not in allowed:
                raise SessionConflict(f"Cannot {action} a {state} session")
            if target != state:
                entry.session = entry.session.model_copy(
                    update={"state": target, "updated_at": datetime.now(UTC)}
                )
            if target == SessionState.STOPPED:
                entry.token_hash = b""
                if self._active == session_id:
                    self._active = None
            return entry.session

    def authorize(self, session_id: UUID, token: str) -> bool:
        return bool(
            token
            and token.isascii()
            and self.authorize_hash(session_id, hashlib.sha256(token.encode()).digest())
        )

    def authorize_hash(self, session_id: UUID, token_hash: bytes) -> bool:
        with self._lock:
            entry = self._sessions.get(session_id)
            return bool(
                not self._closed
                and entry is not None
                and entry.session.state in {SessionState.RUNNING, SessionState.PAUSED}
                and entry.failed_attempts < 5
                and hmac.compare_digest(entry.token_hash, token_hash)
            )

    def authentication_failed(self, session_id: UUID) -> int:
        with self._lock:
            entry = self._sessions.get(session_id)
            if entry is None:
                return 0
            entry.failed_attempts = min(6, entry.failed_attempts + 1)
            return entry.failed_attempts

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            if self._active is not None:
                self.transition(self._active, "stop")

    def _entry(self, session_id: UUID) -> _Entry:
        try:
            return self._sessions[session_id]
        except KeyError:
            raise SessionNotFound("Session not found") from None
