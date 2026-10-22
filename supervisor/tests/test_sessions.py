"""Lifecycle transitions, immutable snapshots and the single-session invariant."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from uuid import UUID, uuid4

import pytest
from supervisor.sessions import SessionConflict, SessionManager, SessionNotFound, SessionState


def at_state(manager: SessionManager, state: str) -> UUID:
    session = manager.create()
    if state in {"running", "paused"}:
        manager.transition(session.id, "start")
    if state == "paused":
        manager.transition(session.id, "pause")
    if state == "stopped":
        manager.transition(session.id, "stop")
    return session.id


@pytest.mark.parametrize("initial", list(SessionState))
@pytest.mark.parametrize("action", ["start", "pause", "resume", "stop"])
def test_transition_table(initial: SessionState, action: str) -> None:
    expected = {
        "created": {"start": "running", "stop": "stopped"},
        "running": {"start": "running", "pause": "paused", "resume": "running", "stop": "stopped"},
        "paused": {"pause": "paused", "resume": "running", "stop": "stopped"},
        "stopped": {"stop": "stopped"},
    }
    manager = SessionManager()
    session_id = at_state(manager, initial)
    previous = manager.get(session_id)
    if action not in expected[initial]:
        with pytest.raises(SessionConflict):
            manager.transition(session_id, action)
        assert manager.get(session_id) == previous
    else:
        session = manager.transition(session_id, action)
        assert session.state == expected[initial][action]
        assert session.created_at == previous.created_at
        assert session.updated_at >= previous.updated_at
        if session.state == initial:
            assert session.updated_at == previous.updated_at


@pytest.mark.parametrize("state", ["created", "running", "paused"])
def test_each_live_state_reserves_the_only_slot(state: str) -> None:
    manager = SessionManager()
    session_id = at_state(manager, state)
    with pytest.raises(SessionConflict):
        manager.create()
    manager.transition(session_id, "stop")
    replacement = manager.create()
    assert replacement.id != session_id
    assert manager.get(session_id).state == "stopped"


def test_concurrent_creation_is_atomic() -> None:
    manager = SessionManager()

    def create() -> UUID | None:
        try:
            return manager.create().id
        except SessionConflict:
            return None

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _: create(), range(32)))
    assert sum(value is not None for value in results) == 1
    assert len(manager.list()) == 1


def test_tokens_are_scoped_revoked_and_never_in_snapshots() -> None:
    manager = SessionManager()
    first = manager.create()
    assert len(first.runtime_token) == 43
    assert (
        manager._sessions[first.id].token_hash
        == hashlib.sha256(first.runtime_token.encode()).digest()
    )
    assert not hasattr(manager._sessions[first.id], "token")
    assert not manager.authorize(first.id, first.runtime_token)
    manager.transition(first.id, "start")
    assert manager.authorize(first.id, first.runtime_token)
    assert not manager.authorize(first.id, "bad-token")
    assert not manager.authorize(first.id, "non-ascii-\u00e9")
    assert not manager.authorize(uuid4(), first.runtime_token)
    assert first.runtime_token not in repr(first)
    snapshot = manager.get(first.id)
    assert "runtime_token" not in snapshot.model_dump()
    manager.transition(first.id, "pause")
    assert snapshot.state == "running"
    assert manager.authorize(first.id, first.runtime_token)
    manager.transition(first.id, "stop")
    assert not manager.authorize(first.id, first.runtime_token)
    second = manager.create()
    manager.transition(second.id, "start")
    assert second.runtime_token != first.runtime_token
    assert not manager.authorize(second.id, first.runtime_token)
    # Re-stopping an old session must not release the replacement's slot.
    manager.transition(first.id, "stop")
    with pytest.raises(SessionConflict):
        manager.create()


@pytest.mark.parametrize("state", list(SessionState))
def test_shutdown_stops_the_session_and_prevents_new_work(state: SessionState) -> None:
    manager = SessionManager()
    session_id = at_state(manager, state)
    manager.shutdown()
    manager.shutdown()
    assert manager.get(session_id).state == "stopped"
    with pytest.raises(SessionConflict):
        manager.create()
    with pytest.raises(SessionConflict):
        manager.transition(session_id, "start")


def test_unknown_session_does_not_change_the_current_session() -> None:
    manager = SessionManager()
    session = manager.create()
    with pytest.raises(SessionNotFound):
        manager.get(uuid4())
    with pytest.raises(SessionNotFound):
        manager.transition(uuid4(), "stop")
    assert manager.get(session.id).state == "created"
