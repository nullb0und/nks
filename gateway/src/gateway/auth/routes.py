"""Public auth endpoints; all account-existence responses are uniform."""

from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response

from .crypto import token_hash
from .mail import Mailer, deliver
from .schemas import (
    EmailRequest,
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
    ResetConfirmRequest,
    TokenPair,
    TokenRequest,
)
from .service import AuthService

router = APIRouter(prefix="/v1/auth", tags=["auth"])


def service(request: Request) -> AuthService:
    auth: AuthService = request.app.state.auth
    auth.require_configured()
    return auth


Auth = Annotated[AuthService, Depends(service)]


def mailer(request: Request) -> Mailer:
    provider: Mailer | None = request.app.state.mailer
    if provider is None:
        raise HTTPException(503)
    return provider


Mail = Annotated[Mailer, Depends(mailer)]


def limit(auth: AuthService, request: Request, operation: str, email: str) -> None:
    # Uvicorn alone interprets Forwarded headers, using its explicit trusted-proxy list.
    ip = request.client.host if request.client else "unknown"
    auth.rate_limit(operation, ip, email)


@router.get("/config")
def registration_config(request: Request) -> dict[str, bool]:
    return {"invite_required": bool(request.app.state.settings.registration_invite_required)}


@router.post("/register", status_code=202)
def register(
    body: RegisterRequest,
    request: Request,
    tasks: BackgroundTasks,
    auth: Auth,
    mail: Mail,
) -> dict[str, str]:
    limit(auth, request, "register", str(body.email))
    token = auth.register(
        str(body.email), body.password.get_secret_value(), body.invite_code.get_secret_value()
    )
    if token:
        tasks.add_task(deliver, mail, str(body.email), "verify", token)
    return {"message": "If eligible, you will receive an email with further instructions."}


@router.post("/verify-email", status_code=204)
def verify_email(body: TokenRequest, auth: Auth) -> Response:
    auth.confirm_action(body.token.get_secret_value(), "verify")
    return Response(status_code=204)


@router.post("/login", response_model=TokenPair)
def login(body: LoginRequest, request: Request, auth: Auth) -> TokenPair:
    limit(auth, request, "login", str(body.email))
    return auth.login(str(body.email), body.password.get_secret_value(), body.device_name)


@router.post("/refresh", response_model=TokenPair)
def refresh(body: RefreshRequest, auth: Auth) -> TokenPair:
    pair = auth.refresh(body.refresh_token.get_secret_value())
    assert pair is not None
    return pair


@router.post("/logout", status_code=204)
def logout(body: RefreshRequest, auth: Auth) -> Response:
    auth.refresh(body.refresh_token.get_secret_value(), logout=True)
    return Response(status_code=204)


@router.post("/password-reset/request", status_code=202)
def request_reset(
    body: EmailRequest,
    request: Request,
    tasks: BackgroundTasks,
    auth: Auth,
    mail: Mail,
) -> dict[str, str]:
    limit(auth, request, "reset", str(body.email))
    token = auth.request_reset(str(body.email))
    if token:
        tasks.add_task(deliver, mail, str(body.email), "reset", token)
    return {"message": "If eligible, you will receive an email with further instructions."}


@router.post("/password-reset/confirm", status_code=204)
def confirm_reset(body: ResetConfirmRequest, request: Request, auth: Auth) -> Response:
    limit(auth, request, "reset-confirm", token_hash(body.token.get_secret_value()))
    auth.confirm_action(body.token.get_secret_value(), "reset", body.password.get_secret_value())
    return Response(status_code=204)
