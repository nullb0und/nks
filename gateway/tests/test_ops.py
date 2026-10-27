"""Staging checks fail on redirects; rollback pauses future auto-deploys first."""

import json
from typing import Any

import pytest
from httpx2 import Client, MockTransport, Request, Response

from gateway import ops


def test_https_uptime_checks_health_readiness_and_hsts(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def handle(request: Request) -> Response:
        seen.append(request.url.path)
        return Response(
            200,
            json={"status": "ok" if request.url.path == "/healthz" else "ready"},
            headers={"Strict-Transport-Security": "max-age=31536000"},
        )

    monkeypatch.setattr(
        ops, "Client", lambda **kwargs: Client(transport=MockTransport(handle), **kwargs)
    )
    ops.check_uptime("https://gateway.example")
    assert seen == ["/healthz", "/readyz"]


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "https://user:secret@example.com",
        "https://example.com/path",
        "https://example.com?secret=x",
    ],
)
def test_unsafe_uptime_origins_are_rejected(url: str) -> None:
    with pytest.raises(ValueError):
        ops.check_uptime(url)


@pytest.mark.parametrize("status", [301, 500])
def test_uptime_does_not_accept_redirects_or_errors(
    status: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    def handle(request: Request) -> Response:
        return Response(status, headers={"Location": "https://elsewhere.example"})

    monkeypatch.setattr(
        ops, "Client", lambda **kwargs: Client(transport=MockTransport(handle), **kwargs)
    )
    with pytest.raises(RuntimeError):
        ops.check_uptime("https://gateway.example")


def test_rollback_disables_autodeploy_before_requesting_previous_deploy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[str, str, Any]] = []

    def handle(request: Request) -> Response:
        assert request.headers["authorization"] == "Bearer test-only"
        seen.append((request.method, request.url.path, json.loads(request.content)))
        return Response(200 if request.method == "PATCH" else 201)

    monkeypatch.setattr(
        ops, "Client", lambda **kwargs: Client(transport=MockTransport(handle), **kwargs)
    )
    ops.rollback("srv-abc123", "dep-abc123", "test-only")
    assert seen == [
        ("PATCH", "/v1/services/srv-abc123", {"autoDeployTrigger": "off"}),
        ("POST", "/v1/services/srv-abc123/rollback", {"deployId": "dep-abc123"}),
    ]


def test_rollback_refuses_path_injection() -> None:
    with pytest.raises(ValueError):
        ops.rollback("srv-abc/../../other", "dep-abc", "test-only")
