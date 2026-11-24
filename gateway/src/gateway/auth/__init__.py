"""Gateway credential dependencies, applied centrally to all versioned routes."""

import secrets

from fastapi import HTTPException, Request
from starlette._utils import get_route_path

from gateway.config import Settings

from .crypto import unauthorized
from .schemas import UserInfo
from .service import AuthService

AUTH_PATHS = frozenset(
    {
        "/v1/auth/register",
        "/v1/auth/config",
        "/v1/auth/verify-email",
        "/v1/auth/login",
        "/v1/auth/refresh",
        "/v1/auth/logout",
        "/v1/auth/password-reset/request",
        "/v1/auth/password-reset/confirm",
    }
)


def require_user(request: Request) -> UserInfo:
    """Validate signature, account and session family; return a typed immutable user."""
    if isinstance(getattr(request.state, "user", None), UserInfo):
        user: UserInfo = request.state.user
        return user
    supplied = request.headers.getlist("authorization")
    if len(supplied) != 1 or len(supplied[0]) > 4096:
        raise unauthorized()
    scheme, _, raw = supplied[0].partition(" ")
    if scheme.lower() != "bearer" or not raw or " " in raw:
        raise unauthorized()
    auth: AuthService = request.app.state.auth
    user = auth.current_user(raw)
    request.state.user = user
    return user


def enforce_v1_auth(request: Request) -> None:
    """App-wide dependency also protects future /v1 routes added outside the router."""
    # Use the same mount/root_path handling as Starlette's route matcher.
    path = get_route_path(request.scope)
    if (path == "/v1" or path.startswith("/v1/")) and path not in AUTH_PATHS:
        require_user(request)


def require_metrics_token(request: Request) -> None:
    settings: Settings = request.app.state.settings
    if settings.metrics_token is None:
        raise HTTPException(status_code=503)
    expected = f"Bearer {settings.metrics_token.get_secret_value()}".encode()
    supplied = request.headers.get("authorization", "").encode()
    if not secrets.compare_digest(expected, supplied):
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
