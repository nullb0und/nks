"""A finite gateway SSE fixture used with the real native/container runtime."""

import asyncio
import json
import socket
import ssl
import threading
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import httpx2
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Request
from gateway.providers.chat import ChatStreamResponse
from gateway.providers.types import Event
from pydantic import TypeAdapter
from supervisor.model_proxy import ModelProxy, ProxySettings


class GatewayStream(httpx2.AsyncByteStream):
    def __init__(self, events: list[dict[str, Any]], *, hang: bool = False):
        self.events, self.hang, self.closed = events, hang, False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for event in self.events:
            yield f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode()
        if self.hang:
            await asyncio.sleep(60)

    async def aclose(self) -> None:
        self.closed = True


class MockGateway:
    def __init__(self, token: str, *, hang: bool = False):
        self.token, self.hang = token, hang
        self.requests: list[dict[str, Any]] = []
        self.streams: list[GatewayStream] = []

    def respond(self, request: httpx2.Request) -> httpx2.Response:
        assert request.headers["Authorization"] == "Bearer " + self.token
        payload = json.loads(request.content)
        assert payload["provider"] == "anthropic" and payload["model"] == "claude-default"
        assert payload["stream"] is True
        assert all("input_schema" in tool for tool in payload["parameters"]["tools"])
        self.requests.append(payload)
        events: list[dict[str, Any]] = [
            {"type": "message_start", "id": "message", "model_alias": "claude-default"}
        ]
        if len(self.requests) == 1:
            events += [
                {
                    "type": "tool_call_delta",
                    "index": 0,
                    "id": "echo_call",
                    "name": "echo",
                    "arguments_delta": '{"text":"hello"}',
                },
                {
                    "type": "tool_call_complete",
                    "index": 0,
                    "id": "echo_call",
                    "name": "echo",
                    "arguments": {"text": "hello"},
                },
            ]
            reason = "tool_use"
        elif len(self.requests) == 2:
            assert payload["messages"][-1]["tool_call_id"] == "echo_call"
            assert json.loads(payload["messages"][-1]["content"]) == {"text": "hello"}
            events.append({"type": "text_delta", "index": 0, "text": "Conversation complete."})
            reason = "end_turn"
        else:
            events.append({"type": "text_delta", "index": 0, "text": "Follow-up reply."})
            reason = "end_turn"
        if not self.hang:
            events += [
                {"type": "usage", "input_tokens": 10, "output_tokens": 5},
                {"type": "message_stop", "stop_reason": reason},
            ]
        stream = GatewayStream(events, hang=self.hang)
        self.streams.append(stream)
        return httpx2.Response(200, headers={"content-type": "text/event-stream"}, stream=stream)

    def proxy(self) -> ModelProxy:
        return ModelProxy(
            ProxySettings("https://mock-gateway.invalid"),
            dev_token=self.token,
            transport=httpx2.MockTransport(self.respond),
        )


@contextmanager
def https_gateway(directory: Path, gateway: MockGateway) -> Iterator[ModelProxy]:
    """Actual TLS/HTTP/SSE delivery with production disconnect handling and a test CA."""
    directory.mkdir()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SA-24 local test")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(minutes=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.create_default_context(cafile=str(cert_path))
    app = FastAPI()
    adapter = TypeAdapter(Event)

    @app.post("/v1/chat")
    async def chat(request: Request) -> ChatStreamResponse:
        gateway.respond(
            httpx2.Request(
                "POST",
                str(request.url),
                headers={"Authorization": request.headers["Authorization"]},
                content=await request.body(),
            )
        )
        stream = gateway.streams[-1]

        async def source() -> AsyncIterator[Event]:
            try:
                for event in stream.events:
                    yield adapter.validate_python(event)
                if stream.hang:
                    await asyncio.sleep(60)
            finally:
                await stream.aclose()

        iterator = source()
        return ChatStreamResponse(request, iterator, await anext(iterator))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                access_log=False,
                log_level="error",
                ssl_certfile=str(cert_path),
                ssl_keyfile=str(key_path),
            )
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started
            yield ModelProxy(
                ProxySettings(f"https://127.0.0.1:{port}"),
                dev_token=gateway.token,
                transport=httpx2.AsyncHTTPTransport(verify=context, trust_env=False),
            )
        finally:
            server.should_exit = True
            thread.join(timeout=5)
            assert not thread.is_alive(), "Mock HTTPS gateway failed to stop"
