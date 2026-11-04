"""Allowlisted telemetry. Never serialize bodies, headers, query strings or exceptions."""

from __future__ import annotations

import json
import logging
import sys
from typing import TYPE_CHECKING, Any

import sentry_sdk

if TYPE_CHECKING:
    from sentry_sdk._types import Event

from gateway.config import Settings

EVENTS = frozenset(
    {"request_complete", "model_request_complete", "gateway_error", "configuration_invalid"}
)
FIELDS = (
    "request_id",
    "method",
    "route",
    "status",
    "duration_ms",
    "error_type",
    "model_alias",
    "input_tokens",
    "output_tokens",
)
log = logging.getLogger("gateway")


class SafeJsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        event = (
            record.msg if isinstance(record.msg, str) and record.msg in EVENTS else "library_event"
        )
        payload: dict[str, object] = {"event": event, "level": record.levelname.lower()}
        for field in FIELDS:
            value = getattr(record, field, None)
            if isinstance(value, str | int | float):
                payload[field] = value
        return json.dumps(payload, separators=(",", ":"))


def configure_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(SafeJsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.WARNING)
    log.setLevel(logging.INFO)
    for name in ("uvicorn.access", "httpx2", "httpcore2", "anthropic", "sqlalchemy.engine"):
        logging.getLogger(name).setLevel(logging.WARNING)


def sanitize_sentry_event(event: Event, hint: dict[str, Any]) -> Event:
    return {
        "level": "error",
        "message": "Gateway request failed",
        "tags": {
            key: str(event.get("tags", {}).get(key, "unknown"))
            for key in ("request_id", "error_type")
        },
    }


class ErrorTracker:
    def __init__(self, settings: Settings) -> None:
        self.client = (
            sentry_sdk.Client(
                dsn=settings.sentry_dsn.get_secret_value(),
                default_integrations=False,
                auto_enabling_integrations=False,
                integrations=[],
                send_default_pii=False,
                max_request_body_size="never",
                include_local_variables=False,
                traces_sample_rate=0,
                before_send=sanitize_sentry_event,
            )
            if settings.sentry_dsn
            else None
        )

    def report(self, request_id: str, error_type: str) -> None:
        if self.client:
            self.client.capture_event(
                {
                    "level": "error",
                    "message": "Gateway request failed",
                    "tags": {"request_id": request_id, "error_type": error_type},
                }
            )

    def close(self) -> None:
        if self.client:
            self.client.close(timeout=2)
