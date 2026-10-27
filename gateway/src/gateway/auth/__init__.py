"""Service credential checks. User/session authentication is owned by SA-18."""

import secrets

from fastapi import HTTPException, Request

from gateway.config import Settings


def require_metrics_token(request: Request) -> None:
    settings: Settings = request.app.state.settings
    if settings.metrics_token is None:
        raise HTTPException(status_code=503)
    expected = f"Bearer {settings.metrics_token.get_secret_value()}".encode()
    supplied = request.headers.get("authorization", "").encode()
    if not secrets.compare_digest(expected, supplied):
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
