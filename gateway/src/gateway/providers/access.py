"""Temporary SA-17 chat credential; SA-18's dependency takes precedence when present."""

import hashlib
import secrets
from collections.abc import Callable
from typing import Any, cast

from fastapi import HTTPException, Request

from gateway import auth
from gateway.config import Settings


def require_chat_token(request: Request) -> None:
    settings: Settings = request.app.state.settings
    values = request.headers.getlist("authorization")
    if len(values) != 1 or not values[0].startswith("Bearer "):
        raise HTTPException(401, headers={"WWW-Authenticate": "Bearer"})
    if settings.chat_token is None:
        raise HTTPException(503)
    expected = hashlib.sha256(f"Bearer {settings.chat_token.get_secret_value()}".encode()).digest()
    supplied = hashlib.sha256(values[0].encode()).digest()
    if not secrets.compare_digest(expected, supplied):
        raise HTTPException(401, headers={"WWW-Authenticate": "Bearer"})


def chat_auth_dependency() -> Callable[..., Any]:
    # Resolve once at app construction, so FastAPI resolves all real user dependencies.
    # A rejected user credential must never fall back to the temporary service credential.
    return cast(Callable[..., Any], getattr(auth, "require_user", require_chat_token))
