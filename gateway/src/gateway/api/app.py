"""Gateway skeleton. The model provider path intentionally returns HTTP 501."""

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException

from gateway import __version__
from gateway.auth import require_metrics_token
from gateway.config import Settings
from gateway.db import Database
from gateway.metering import Metrics
from gateway.observability import ErrorTracker
from gateway.providers import upstream_client

from .middleware import GatewayMiddleware, error_response
from .models import ChatRequest, ErrorResponse

ERRORS = {
    400: ("invalid_request", "Invalid request."),
    401: ("unauthorized", "Authentication required."),
    404: ("not_found", "Endpoint not found."),
    405: ("method_not_allowed", "Method not allowed."),
    413: ("body_too_large", "Request exceeds 5 MiB."),
    422: ("invalid_request", "Invalid request."),
    500: ("internal_error", "Internal server error."),
    501: ("not_implemented", "Provider adapters are not implemented yet."),
    503: ("service_unavailable", "Service unavailable."),
    504: ("request_timeout", "Request deadline exceeded."),
}


def create_app(
    settings: Settings | None = None,
    *,
    readiness: Callable[[], Awaitable[bool]] | None = None,
) -> FastAPI:
    settings = settings or Settings()
    database = Database(settings)
    metrics = Metrics()
    tracker = ErrorTracker(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with upstream_client(settings) as upstream:
            app.state.upstream = upstream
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
    )
    app.state.settings = settings
    app.state.database = database
    app.state.metrics = metrics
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

    @app.post("/v1/chat", response_model=ErrorResponse, status_code=501)
    async def chat(request: ChatRequest) -> Response:
        return error_response(501, *ERRORS[501])

    @app.get("/metrics", dependencies=[Depends(require_metrics_token)], include_in_schema=False)
    async def prometheus() -> Response:
        return Response(metrics.render(), media_type="text/plain; version=0.0.4; charset=utf-8")

    return app
