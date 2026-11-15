"""Host-only gateway token ownership, bounded SSE relay and cancellation."""

import asyncio
import logging
import re
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass, field
from time import perf_counter
from typing import TypedDict
from urllib.parse import urlsplit
from uuid import UUID

import httpx2

from .protocol import EventSequence, ProxyError, sse, strict_json

log = logging.getLogger("supervisor.model_proxy")
Send = Callable[[str, dict[str, object]], Awaitable[None]]
Audit = Callable[[UUID, dict[str, object]], bool]


class Notification(TypedDict):
    seq: int
    type: str
    session: str


@dataclass(frozen=True)
class ProxySettings:
    gateway_url: str
    model_alias: str = "claude-default"
    total_seconds: float = 300
    connect_seconds: float = 10

    def __post_init__(self) -> None:
        url = urlsplit(self.gateway_url)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username
            or url.password
            or url.path not in {"", "/"}
            or url.query
            or url.fragment
        ):
            raise ValueError("Gateway must be an HTTPS origin")
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", self.model_alias):
            raise ValueError("Invalid model alias")
        if not 0 < self.connect_seconds <= 10 or not 0 < self.total_seconds <= 300:
            raise ValueError("Invalid proxy deadlines")


@dataclass(repr=False)
class Credentials:
    _token: str | None = field(default=None, repr=False)
    generation: int = 0
    changed: asyncio.Event = field(default_factory=asyncio.Event)

    def set(self, token: str) -> None:
        if not 1 <= len(token) <= 16384 or not all(33 <= ord(c) <= 126 for c in token):
            raise ValueError("Invalid access token")
        self._token = token
        self.generation += 1
        self.changed.set()

    async def get(self) -> tuple[str, int]:
        while self._token is None:
            self.changed.clear()
            await self.changed.wait()
        return self._token, self.generation

    def expire(self, generation: int) -> bool:
        if generation != self.generation:
            return False
        self._token = None
        self.changed.clear()
        return True

    def clear(self) -> None:
        self._token = None

    @property
    def available(self) -> bool:
        return self._token is not None


class ModelProxy:
    def __init__(
        self,
        settings: ProxySettings,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
        dev_token: str | None = None,
    ) -> None:
        self.settings = settings
        self.credentials = Credentials()
        if dev_token:
            self.credentials.set(dev_token)
        self.client = httpx2.AsyncClient(
            timeout=httpx2.Timeout(settings.total_seconds, connect=settings.connect_seconds),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )
        self.tasks: dict[UUID, asyncio.Task[None]] = {}
        # Credential notifications contain no token or upstream body. UI polls with a cursor.
        self.notifications: list[Notification] = []
        self.sequence = 0

    def notify_expired(self, session: UUID) -> None:
        self.sequence += 1
        self.notifications.append(
            {"seq": self.sequence, "type": "credentials.expired", "session": str(session)}
        )
        del self.notifications[:-100]

    def start(
        self,
        session: UUID,
        request_id: str,
        payload: dict[str, object],
        send: Send,
        audit: Audit,
    ) -> bool:
        if session in self.tasks:
            return False
        task = asyncio.create_task(self._run(session, request_id, payload, send, audit))
        self.tasks[session] = task
        return True

    async def cancel(self, session: UUID) -> None:
        task = self.tasks.get(session)
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            if self.tasks.get(session) is task:
                self.tasks.pop(session)

    async def close(self) -> None:
        await asyncio.gather(*(self.cancel(session) for session in tuple(self.tasks)))
        await self.client.aclose()
        self.credentials.clear()

    async def sign_in(self, email: str, password: str) -> None:
        try:
            async with asyncio.timeout(15):
                async with self.client.stream(
                    "POST",
                    self.settings.gateway_url.rstrip("/") + "/v1/auth/login",
                    json={"email": email, "password": password, "device_name": "SAW Desktop"},
                ) as response:
                    if response.status_code in {400, 401, 422}:
                        raise ProxyError("sign_in_rejected")
                    if response.status_code == 429:
                        raise ProxyError("rate_limited")
                    if response.status_code != 200:
                        raise ProxyError("gateway_unavailable")
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(body) + len(chunk) > 32768:
                            raise ValueError("Invalid sign-in response")
                        body.extend(chunk)
                    token = strict_json(bytes(body))["access_token"]
                    if not isinstance(token, str):
                        raise ValueError("Invalid sign-in response")
                    self.credentials.set(token)
        except (TimeoutError, httpx2.HTTPError, ValueError, KeyError, TypeError, RecursionError):
            raise ProxyError("gateway_unavailable") from None

    async def _run(
        self,
        session: UUID,
        request_id: str,
        payload: dict[str, object],
        send: Send,
        audit: Audit,
    ) -> None:
        began, received = perf_counter(), [0]
        usage: dict[str, object] = {}
        try:
            async with asyncio.timeout(self.settings.total_seconds):
                await self._forward(session, request_id, payload, send, received, usage)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            if isinstance(error, ProxyError):
                code, retryable = error.code, error.retryable
            elif isinstance(error, (TimeoutError, httpx2.TimeoutException)):
                code, retryable = "gateway_timeout", not received[0]
            elif isinstance(error, httpx2.TransportError):
                code, retryable = "gateway_unavailable", not received[0]
            else:
                code, retryable = "invalid_response", False
            log.warning("model.proxy_failed code=%s", code)
            with suppress(Exception):
                await send("model.error", {"id": request_id, "code": code, "retryable": retryable})
        finally:
            audit(
                session,
                {
                    "type": "model.response",
                    "model_alias": self.settings.model_alias,
                    "output_bytes": received[0],
                    "latency_ms": (perf_counter() - began) * 1000,
                    **usage,
                },
            )
            self.tasks.pop(session, None)

    async def _forward(
        self,
        session: UUID,
        request_id: str,
        payload: dict[str, object],
        send: Send,
        received: list[int],
        usage: dict[str, object],
    ) -> None:
        attempts = 0
        while True:
            token, generation = await self.credentials.get()
            refresh, retry = False, False
            try:
                async with self.client.stream(
                    "POST",
                    self.settings.gateway_url.rstrip("/") + "/v1/chat",
                    json={**payload, "stream": True},
                    headers={"Authorization": f"Bearer {token}", "Accept": "text/event-stream"},
                ) as response:
                    del token
                    if response.status_code == 401:
                        if self.credentials.expire(generation):
                            self.notify_expired(session)
                        refresh = True
                    elif response.status_code in {429, 502, 503, 504}:
                        code = (
                            "rate_limited" if response.status_code == 429 else "gateway_unavailable"
                        )
                        # A JSON error body is already a first byte. Surface its safe
                        # retry hint to the runtime, but never automatically replay it.
                        body = bytearray()
                        async for chunk in response.aiter_bytes():
                            received[0] += len(chunk)
                            body.extend(chunk)
                            if len(body) > 16384:
                                raise ProxyError(code)
                        if body:
                            retryable = False
                            with suppress(ValueError, TypeError, AttributeError, RecursionError):
                                retryable = (
                                    strict_json(bytes(body)).get("error", {}).get("retryable")
                                    is True
                                )
                            raise ProxyError(code, retryable)
                        if attempts >= 2:
                            raise ProxyError(code, True)
                        retry = True
                    elif response.status_code != 200:
                        raise ProxyError("gateway_rejected")
                    elif (
                        response.headers.get("content-type", "").split(";")[0]
                        != "text/event-stream"
                    ):
                        raise ProxyError("invalid_response")
                    else:
                        sequence = EventSequence()
                        async for event in sse(response, received):
                            sequence.accept(event)
                            if (
                                event["type"] == "message_start"
                                and event["model_alias"] != self.settings.model_alias
                            ):
                                raise ProxyError("invalid_response")
                            if event["type"] == "usage":
                                usage.update({k: v for k, v in event.items() if k != "type"})
                            await send("model.event", {"id": request_id, "event": event})
                            if sequence.stopped:
                                return
                        raise ProxyError("incomplete_response")
            except httpx2.TransportError:
                if received[0] or attempts >= 2:
                    raise
                retry = True
            if refresh:
                continue
            if retry:
                attempts += 1
                await asyncio.sleep(0.1 * 2 ** (attempts - 1))
