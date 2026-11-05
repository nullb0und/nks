"""HTTP boundaries and pass-through privacy regression tests."""

import asyncio
import io
import json
import logging
from collections.abc import Iterator
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import Request
from fastapi.testclient import TestClient
from gateway.api.app import create_app
from gateway.api.middleware import MAX_BODY_BYTES
from gateway.auth import enforce_v1_auth
from gateway.config import Settings
from gateway.observability import SafeJsonFormatter, sanitize_sentry_event
from pydantic import SecretStr, ValidationError

PROMPT = "sensitive-prompt-canary-8f4e42"
METRICS_TOKEN = "test-metrics-token-" + "a" * 32
CHAT_TOKEN = "test-chat-token-" + "b" * 32


def settings(**overrides: Any) -> Settings:
    return Settings(
        environment="test",
        metrics_token=SecretStr(METRICS_TOKEN),
        chat_token=SecretStr(CHAT_TOKEN),
        **overrides,
    )


def chat(**overrides: Any) -> dict[str, Any]:
    return {
        "provider": "openai",
        "model": "future-model",
        "messages": [{"role": "user", "content": PROMPT}],
        **overrides,
    }


@pytest.fixture
def client() -> Iterator[TestClient]:
    async def available() -> bool:
        return True

    app = create_app(settings(), readiness=available)
    # SA-17 payload/telemetry tests isolate auth; SA-18 exercises the real boundary separately.
    app.dependency_overrides[enforce_v1_auth] = lambda: None
    with TestClient(app) as connection:
        yield connection


def test_health_version_readiness_and_openapi(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/readyz").json() == {"status": "ready"}
    assert client.get("/version").json() == {"version": "0.1.0", "revision": "development"}
    schema = client.get("/openapi.json").json()
    assert schema["paths"]["/v1/chat"]["post"]["requestBody"]["required"]
    assert schema["components"]["schemas"]["ChatRequest"]["required"] == [
        "provider",
        "model",
        "messages",
    ]
    assert schema["components"]["schemas"]["ChatRequest"]["additionalProperties"] is False
    assert client.get("/docs").status_code == 200


@pytest.mark.parametrize(
    "payload", [chat(), chat(stream=True), chat(parameters={"temperature": 0.5})]
)
def test_chat_is_explicitly_501(client: TestClient, payload: dict[str, Any]) -> None:
    response = client.post("/v1/chat", json=payload)
    assert response.status_code == 501
    assert response.json() == {
        "error": {
            "code": "not_implemented",
            "message": "Provider adapters are not implemented yet.",
        }
    }


@pytest.mark.parametrize(
    "payload",
    [
        chat(provider="unknown"),
        chat(model=""),
        chat(messages=[]),
        chat(authorization="secret"),
        chat(messages=[{"role": "user", "content": PROMPT, "secret": PROMPT}]),
        chat(messages=[{"role": "tool", "content": PROMPT}]),
        chat(messages=[{"role": "user", "content": PROMPT, "tool_call_id": "call"}]),
        chat(
            messages=[
                {
                    "role": "user",
                    "content": PROMPT,
                    "tool_calls": [{"id": "x", "name": "tool", "arguments": {}}],
                }
            ]
        ),
        chat(messages=[{"role": "assistant", "content": PROMPT, "tool_calls": None}]),
        chat(messages=[{"role": "assistant", "content": PROMPT, "tool_calls": []}]),
    ],
)
def test_validation_never_reflects_body(client: TestClient, payload: dict[str, Any]) -> None:
    response = client.post("/v1/chat", json=payload)
    assert response.status_code == 422
    assert response.json() == {"error": {"code": "invalid_request", "message": "Invalid request."}}
    assert PROMPT not in response.text


def test_final_tool_request_contract(client: TestClient) -> None:
    payload = chat(
        messages=[
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": "call-1", "name": "tool", "arguments": {"nested": [1, True, None]}}
                ],
            },
            {"role": "tool", "content": "result", "tool_call_id": "call-1"},
        ]
    )
    assert client.post("/v1/chat", json=payload).status_code == 501


def test_request_id_is_canonical_or_replaced(client: TestClient) -> None:
    supplied = str(uuid4())
    assert (
        client.get("/healthz", headers={"X-Request-ID": supplied}).headers["x-request-id"]
        == supplied
    )
    response = client.get("/healthz", headers={"X-Request-ID": PROMPT})
    assert str(UUID(response.headers["x-request-id"])) == response.headers["x-request-id"]
    assert PROMPT not in str(response.headers)


def test_metrics_are_protected_and_labels_are_bounded(client: TestClient) -> None:
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/" + PROMPT).status_code == 404
    response = client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
    assert response.status_code == 200
    assert "gateway_http_requests_total" in response.text
    assert PROMPT not in response.text and METRICS_TOKEN not in response.text
    assert 'route="unmatched"' in response.text
    assert "Access-Control-Allow-Origin" not in response.headers


def test_cors_and_uniform_404_405(client: TestClient) -> None:
    for method, path, status in (("get", "/missing", 404), ("post", "/healthz", 405)):
        response = getattr(client, method)(path)
        assert response.status_code == status and set(response.json()) == {"error"}
    response = client.options(
        "/v1/chat",
        headers={"Origin": "https://untrusted.example", "Access-Control-Request-Method": "POST"},
    )
    assert response.status_code == 405
    assert "Access-Control-Allow-Origin" not in response.headers


def test_declared_and_streamed_body_limit(client: TestClient) -> None:
    assert (
        client.post(
            "/v1/chat", content=b"", headers={"Content-Length": str(MAX_BODY_BYTES + 1)}
        ).status_code
        == 413
    )

    def chunks() -> Iterator[bytes]:
        yield b"x" * (MAX_BODY_BYTES // 2)
        yield b"x" * (MAX_BODY_BYTES // 2 + 1)

    assert client.post("/v1/chat", content=chunks()).status_code == 413
    for length in ("bad", "-1", "9" * 30):
        assert (
            client.post("/v1/chat", content=b"x", headers={"Content-Length": length}).status_code
            == 400
        )
    assert client.post("/v1/chat", content=b"x", headers={"Content-Length": "2"}).status_code == 400


def test_body_limit_exact_boundary(client: TestClient) -> None:
    # An exactly-at-limit invalid JSON body reaches validation, rather than 413.
    response = client.post(
        "/v1/chat", content=b"x" * MAX_BODY_BYTES, headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 422


def test_readiness_failure_is_generic() -> None:
    async def broken() -> bool:
        raise RuntimeError(PROMPT)

    with TestClient(create_app(settings(), readiness=broken)) as client:
        response = client.get("/readyz")
        assert response.status_code == 503 and PROMPT not in response.text
        assert client.get("/healthz").status_code == 200


def test_staging_https_and_hsts() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = (
        Ed25519PrivateKey.generate()
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )
    config = Settings(
        environment="staging",
        database_url=SecretStr("postgresql://user:test-only@db/gateway"),
        metrics_token=SecretStr(METRICS_TOKEN),
        auth_signing_key=SecretStr(key),
        auth_signing_kid="staging-test",
        auth_pepper=SecretStr("test-only-" + "p" * 32),
        auth_public_url="https://gateway.example",
        smtp_host="smtp.example",
        smtp_from="test@example.com",
    )
    with TestClient(create_app(config)) as client:
        assert client.get("/version").status_code == 400
        response = client.get("https://testserver/version")
        assert response.status_code == 200
        assert (
            response.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"
        )


def test_request_and_response_bodies_never_reach_logs(caplog: pytest.LogCaptureFixture) -> None:
    app = create_app(settings())
    app.dependency_overrides[enforce_v1_auth] = lambda: None

    @app.post("/crash")
    async def crash(request: Request) -> None:
        payload = await request.json()
        raise RuntimeError(payload["content"])

    @app.get("/response-canary")
    async def response_canary() -> dict[str, str]:
        return {"content": PROMPT}

    output = io.StringIO()
    handler = logging.StreamHandler(output)
    handler.setFormatter(SafeJsonFormatter())
    logger = logging.getLogger("gateway")
    logger.addHandler(handler)
    try:
        with (
            caplog.at_level(logging.INFO, logger="gateway"),
            TestClient(app, headers={"Authorization": f"Bearer {CHAT_TOKEN}"}) as client,
        ):
            assert client.post("/v1/chat", json=chat()).status_code == 501
            assert client.post("/v1/chat", json={"unexpected": PROMPT}).status_code == 422
            response = client.post("/crash", json={"content": PROMPT})
            assert response.status_code == 500 and PROMPT not in response.text
            assert client.get("/response-canary").json() == {"content": PROMPT}
            assert client.get("/" + PROMPT, params={"prompt": PROMPT}).status_code == 404
    finally:
        logger.removeHandler(handler)
    assert PROMPT not in caplog.text
    assert PROMPT not in output.getvalue()
    records = [json.loads(line) for line in output.getvalue().splitlines()]
    assert any(record["event"] == "gateway_error" for record in records)
    assert all("request_id" in record for record in records)


def test_foreign_logger_messages_and_sentry_bodies_are_dropped() -> None:
    record = logging.LogRecord("foreign", logging.ERROR, "", 1, PROMPT, (), None)
    assert PROMPT not in SafeJsonFormatter().format(record)
    event: Any = {
        "request": {"data": PROMPT},
        "exception": {"values": [{"value": PROMPT}]},
        "extra": {"body": PROMPT},
    }
    assert PROMPT not in json.dumps(sanitize_sentry_event(event, {"exc_info": PROMPT}))


def test_timeout_is_uniform() -> None:
    app = create_app(settings(upstream_timeout_seconds=0.001, request_timeout_seconds=0.02))

    @app.get("/slow")
    async def slow() -> None:
        await asyncio.sleep(1)

    with TestClient(app) as client:
        response = client.get("/slow")
        assert response.status_code == 504
        assert response.json()["error"]["code"] == "request_timeout"


def test_configuration_uses_environment_and_masks_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SAW_GATEWAY_DATABASE_URL", "postgresql://user:secret-canary@db/gateway")
    config = Settings(environment="test")
    assert config.sqlalchemy_url.startswith("postgresql+psycopg://")
    assert "secret-canary" not in repr(config)
    with pytest.raises(ValidationError):
        Settings(environment="staging")
    with pytest.raises(ValidationError):
        Settings(database_url=SecretStr("sqlite:///test.db"))
