"""In-memory lifecycle for a single supervisor process."""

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


class CreatedSession(Session):
    # Disclosed once to the authenticated control client, never to list/get callers.
    runtime_token: str = Field(repr=False)


class SessionNotFound(LookupError):
    pass


class SessionConflict(ValueError):
    pass


@dataclass
class _Entry:
    session: Session
    token: str = field(repr=False)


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

    def create(self) -> CreatedSession:
        with self._lock:
            if self._closed or self._active is not None:
                raise SessionConflict("A session already occupies the supervisor")
            now = datetime.now(UTC)
            session = Session(
                id=uuid4(), state=SessionState.CREATED, created_at=now, updated_at=now
            )
            token = secrets.token_urlsafe(32)
            self._sessions[session.id] = _Entry(session, token)
            self._active = session.id
            return CreatedSession(**session.model_dump(), runtime_token=token)

    def get(self, session_id: UUID) -> Session:
        with self._lock:
            return self._entry(session_id).session

    def list(self) -> list[Session]:
        with self._lock:
            return [entry.session for entry in self._sessions.values()]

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
                entry.token = ""
                if self._active == session_id:
                    self._active = None
            return entry.session

    def authorize(self, session_id: UUID, token: str) -> bool:
        with self._lock:
            entry = self._sessions.get(session_id)
            return bool(
                not self._closed
                and entry is not None
                and entry.session.state in {SessionState.RUNNING, SessionState.PAUSED}
                and token
                and token.isascii()
                and secrets.compare_digest(entry.token, token)
            )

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
