"""ASGI request boundary: body cap, deadline, request IDs and safe telemetry."""

import asyncio
from time import perf_counter
from uuid import UUID, uuid4

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gateway.config import Settings
from gateway.metering import Metrics
from gateway.observability import ErrorTracker, log

MAX_BODY_BYTES = 5 * 1024 * 1024
METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})


def error_response(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status)


class GatewayMiddleware:
    def __init__(self, app: ASGIApp, settings: Settings, metrics: Metrics, tracker: ErrorTracker):
        self.app, self.settings, self.metrics, self.tracker = app, settings, metrics, tracker

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = perf_counter()
        headers = dict(scope["headers"])
        try:
            request_id = str(UUID(headers.get(b"x-request-id", b"").decode("ascii")))
        except (ValueError, UnicodeError):
            request_id = str(uuid4())
        scope.setdefault("state", {})["request_id"] = request_id
        status = 500
        response_started = False
        method = scope["method"] if scope["method"] in METHODS else "OTHER"

        async def safe_send(message: Message) -> None:
            nonlocal status, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status = message["status"]
                response_headers = list(message.get("headers", []))
                response_headers.extend(
                    [
                        (b"x-request-id", request_id.encode()),
                        (b"x-content-type-options", b"nosniff"),
                        (b"cache-control", b"no-store"),
                    ]
                )
                if self.settings.https_only:
                    response_headers.append(
                        (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
                    )
                message["headers"] = response_headers
            await send(message)

        async def handle() -> None:
            if (
                self.settings.https_only
                and scope.get("scheme") != "https"
                and scope["path"] not in {"/healthz", "/readyz"}
            ):
                await error_response(400, "https_required", "HTTPS is required.")(
                    scope, receive, safe_send
                )
                return
            lengths = [value for name, value in scope["headers"] if name == b"content-length"]
            if len(lengths) > 1 or (lengths and (not lengths[0].isdigit() or len(lengths[0]) > 20)):
                await error_response(400, "invalid_request", "Invalid Content-Length.")(
                    scope, receive, safe_send
                )
                return
            if lengths and int(lengths[0]) > MAX_BODY_BYTES:
                await error_response(413, "body_too_large", "Request exceeds 5 MiB.")(
                    scope, receive, safe_send
                )
                return
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > MAX_BODY_BYTES:
                    await error_response(413, "body_too_large", "Request exceeds 5 MiB.")(
                        scope, receive, safe_send
                    )
                    return
                body.extend(chunk)
                if not message.get("more_body", False):
                    break
            if lengths and len(body) != int(lengths[0]):
                await error_response(400, "invalid_request", "Invalid Content-Length.")(
                    scope, receive, safe_send
                )
                return

            delivered = False

            async def replay() -> Message:
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": bytes(body), "more_body": False}
                return await receive()

            await self.app(scope, replay, safe_send)

        try:
            async with asyncio.timeout(self.settings.request_timeout_seconds):
                await handle()
        except TimeoutError:
            if not response_started:
                await error_response(504, "request_timeout", "Request deadline exceeded.")(
                    scope, receive, safe_send
                )
        except Exception as error:
            log.error(
                "gateway_error",
                extra={"request_id": request_id, "error_type": type(error).__name__},
            )
            self.tracker.report(request_id, type(error).__name__)
            if not response_started:
                await error_response(500, "internal_error", "Internal server error.")(
                    scope, receive, safe_send
                )
        finally:
            route = getattr(scope.get("route"), "path", "unmatched")
            duration = perf_counter() - started
            self.metrics.observe(method, route, status, duration)
            log.info(
                "request_complete",
                extra={
                    "request_id": request_id,
                    "method": method,
                    "route": route,
                    "status": status,
                    "duration_ms": round(duration * 1000, 3),
                },
            )
