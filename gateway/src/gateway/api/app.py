"""Gateway operations and authenticated provider-neutral chat API."""

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from time import perf_counter
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse

from gateway import __version__
from gateway.auth import enforce_v1_auth, require_metrics_token, require_user
from gateway.auth.mail import Mailer, MailpitHTTPMailer, SMTPMailer
from gateway.auth.routes import router as auth_router
from gateway.auth.schemas import UserInfo
from gateway.auth.service import AuthService
from gateway.config import Settings
from gateway.db import Database
from gateway.metering import Metrics
from gateway.observability import ErrorTracker
from gateway.providers import upstream_client
from gateway.providers.access import chat_auth_dependency
from gateway.providers.chat import ChatStreamResponse, connected, events, normalize, telemetry
from gateway.providers.claude import ClaudeAdapter, make_client
from gateway.providers.types import (
    Adapter,
    Completion,
    ProviderError,
    ProviderErrorResponse,
    ProviderRequest,
    Usage,
)

from .middleware import GatewayMiddleware, error_response
from .models import ChatRequest, ErrorResponse

ERRORS = {
    400: ("invalid_request", "Invalid request."),
    401: ("unauthorized", "Authentication required."),
    404: ("not_found", "Endpoint not found."),
    405: ("method_not_allowed", "Method not allowed."),
    413: ("body_too_large", "Request exceeds 5 MiB."),
    422: ("invalid_request", "Invalid request."),
    429: ("rate_limited", "Too many requests. Try again later."),
    500: ("internal_error", "Internal server error."),
    501: ("not_implemented", "Provider adapters are not implemented yet."),
    503: ("service_unavailable", "Service unavailable."),
    504: ("request_timeout", "Request deadline exceeded."),
}


def create_app(
    settings: Settings | None = None,
    *,
    readiness: Callable[[], Awaitable[bool]] | None = None,
    adapter: Adapter | None = None,
    database: Database | None = None,
    mailer: Mailer | None = None,
) -> FastAPI:
    settings = settings or Settings()
    database = database or Database(settings)
    auth = AuthService(settings, database.engine)
    metrics = Metrics()
    tracker = ErrorTracker(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            app.state.upstream = await stack.enter_async_context(upstream_client(settings))
            if adapter is None and settings.claude_api_key:
                client = await stack.enter_async_context(make_client(settings))
                app.state.adapter = ClaudeAdapter(client, settings)
            try:
                yield
            finally:
                await database.close()
                tracker.close()

    app = FastAPI(
        title="SAW model gateway",
        version=__version__,
        lifespan=lifespan,
        responses={code: {"model": ErrorResponse} for code in ERRORS},
        dependencies=[Depends(enforce_v1_auth)],
    )
    app.state.settings = settings
    app.state.database = database
    app.state.metrics = metrics
    app.state.adapter = adapter
    app.state.auth = auth
    app.state.mailer = mailer or (
        MailpitHTTPMailer(settings)
        if settings.mail_provider == "mailpit"
        else (SMTPMailer(settings) if settings.smtp_host and settings.smtp_from else None)
    )
    # Development may run health/docs without secrets; deployed auth must fail closed at startup.
    if settings.https_only:
        auth.require_configured()
        if app.state.mailer is None:
            raise ValueError("An email provider is required for deployed auth")
    app.include_router(auth_router)
    app.add_middleware(GatewayMiddleware, settings=settings, metrics=metrics, tracker=tracker)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, error: HTTPException) -> Response:
        code, message = ERRORS.get(error.status_code, ("request_rejected", "Request rejected."))
        response = error_response(error.status_code, code, message)
        if error.headers:
            response.headers.update(error.headers)
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, error: RequestValidationError) -> Response:
        # No errors(), body, error text or offending values in replies or logs.
        return error_response(422, *ERRORS[422])

    @app.exception_handler(ProviderError)
    async def provider_error(request: Request, error: ProviderError) -> Response:
        return JSONResponse({"error": error.detail.model_dump()}, status_code=error.status)

    @app.get("/healthz")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def ready() -> Response:
        try:
            available = await (readiness or database.ready)()
        except Exception:
            available = False
        if not available:
            return error_response(503, *ERRORS[503])
        from fastapi.responses import JSONResponse

        return JSONResponse({"status": "ready"})

    @app.get("/version")
    async def version() -> dict[str, str]:
        return {"version": __version__, "revision": settings.build_revision}

    @app.post(
        "/v1/chat",
        response_model=Completion,
        dependencies=[Depends(chat_auth_dependency())],
        responses={
            200: {"content": {"text/event-stream": {"schema": {"type": "string"}}}},
            **{
                code: {"model": ErrorResponse | ProviderErrorResponse}
                for code in (422, 429, 502, 503, 504)
            },
        },
    )
    async def chat(payload: ProviderRequest | ChatRequest, request: Request) -> Response:
        try:
            normalized = normalize(payload)
        except ValueError:
            return error_response(422, *ERRORS[422])
        if (
            len(normalized.tools) > settings.chat_max_tools
            or normalized.params.max_tokens > settings.chat_max_tokens
        ):
            return error_response(422, *ERRORS[422])
        if normalized.params.model_alias not in settings.claude_model_aliases:
            raise ProviderError("unknown_model", "Unknown model alias.", False, 422)
        provider: Adapter | None = request.app.state.adapter
        if provider is None:
            raise ProviderError("provider_unconfigured", "Provider unavailable.", False, 503)
        if normalized.stream:
            stream = events(request, provider, normalized)
            # Before response headers, upstream failures still have an HTTP error status.
            first = await connected(request, anext(stream))
            return ChatStreamResponse(request, stream, first)
        started, usage = perf_counter(), Usage()
        try:
            completion = await connected(request, provider.complete(normalized))
            usage = completion.usage
            return JSONResponse(completion.model_dump(mode="json"))
        except ProviderError:
            raise
        except HTTPException:
            raise
        except Exception as error:
            raise provider.map_error(error) from None
        finally:
            telemetry(request, normalized, started, usage)

    @app.get("/v1/me", response_model=UserInfo)
    def me(user: Annotated[UserInfo, Depends(require_user)]) -> UserInfo:
        return user

    @app.get("/metrics", dependencies=[Depends(require_metrics_token)], include_in_schema=False)
    async def prometheus() -> Response:
        return Response(metrics.render(), media_type="text/plain; version=0.0.4; charset=utf-8")

    return app
