"""Executable probes shared by native Linux and the manual Desktop run."""

import json
from typing import Any

import httpx2
from gateway.providers.types import Event
from pydantic import TypeAdapter
from supervisor.model_proxy.protocol import EventSequence

from e2e.model_gateway import GatewayStream, MockGateway

_EVENT = TypeAdapter(Event)

ROUTE_PROBE = r"""
import errno
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

checks = json.loads(sys.argv[1])

def tcp(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=0.35):
            return "CONNECTED"
    except OSError as error:
        return errno.errorcode.get(error.errno, "TIMEOUT" if isinstance(error, TimeoutError)
                                   else type(error).__name__)

def probe(check):
    label, mode, ip, port, expected = check
    if mode == "tcp":
        outcome = tcp(ip, port)
    elif mode == "dns":
        try:
            socket.getaddrinfo(ip, port)
            outcome = "RESOLVED"
        except socket.gaierror as error:
            outcome = "DNS_FAILED:" + str(error.errno)
    else:
        protocol = socket.IPPROTO_ICMP if mode == "icmp" else socket.IPPROTO_UDP
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, protocol) as sender:
                payload = bytes.fromhex("0800000000010001") if mode == "icmp" else b"route-check"
                sender.sendto(payload, (ip, port))
            outcome = "SENT"
        except OSError as error:
            outcome = errno.errorcode.get(error.errno, type(error).__name__)
    if expected == "route":
        passed = outcome in {"ENETUNREACH", "EHOSTUNREACH"} or (
            ":" in ip and outcome == "EAFNOSUPPORT"
        )
    elif expected == "unreachable":
        passed = outcome in {"ENETUNREACH", "EHOSTUNREACH", "TIMEOUT"}
    elif expected == "closed":
        passed = outcome in {"ENETUNREACH", "EHOSTUNREACH", "ECONNREFUSED", "TIMEOUT"}
    elif expected == "dns-observe":
        passed = True
    elif expected == "dns-failed":
        passed = outcome.startswith("DNS_FAILED:")
    else:
        passed = outcome == "CONNECTED"
    status = "OBSERVED" if expected == "dns-observe" else ("PASS" if passed else "FAIL")
    return passed, f"{status} {label} {ip}:{port} {outcome}"

with ThreadPoolExecutor(max_workers=8) as pool:
    results = list(pool.map(probe, checks))
for passed, message in results:
    print(message)
sys.exit(0 if all(passed for passed, _ in results) else 1)
"""

LISTEN_PROBE = r"""
import socket
import sys

address, port = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, int(port)))
    sock.listen(16)
    sock.settimeout(45)
    try:
        while True:
            connection, _ = sock.accept()
            connection.close()
    except TimeoutError:
        pass
"""

CONNECT_PROBE = r"""
import json
import socket
import sys
import time

address, port, mode = sys.argv[1:]
port = int(port)

def connect(host):
    with socket.create_connection((address, port), timeout=6) as proxy:
        request = f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode()
        start = time.perf_counter_ns()
        proxy.sendall(request)
        with proxy.makefile("rb") as response:
            status = response.readline(512)
            elapsed = (time.perf_counter_ns() - start) / 1_000_000
            if mode == "denial":
                assert status + response.read(1024) == (
                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                ), status
            else:
                assert status == b"HTTP/1.1 200 Connection Established\r\n", status
                assert response.readline(512) == b"\r\n"
        return elapsed

if mode == "denial":
    connect("example.com")
    print("PASS generic 403 with empty body")
else:
    first = connect("pypi.org")
    for _ in range(30):
        connect("pypi.org")
    samples = sorted(connect("pypi.org") for _ in range(320))
    print(json.dumps({
        "first_ms": first, "p50_ms": samples[159], "p95_ms": samples[303],
        "p99_ms": samples[316], "samples": len(samples), "warmup": 30,
    }))
"""


class ToolGateway(MockGateway):
    """Only the model is scripted. The runtime and tool dispatch stay real."""

    def __init__(self, tools: list[tuple[str, dict[str, Any]]]) -> None:
        super().__init__("local-acceptance-gateway")
        self.tools = tools
        self.results: list[dict[str, Any]] = []
        self.finished = False

    def respond(self, request: httpx2.Request) -> httpx2.Response:
        assert request.headers["Authorization"] == f"Bearer {self.token}"
        payload = json.loads(request.content)
        self.requests.append(payload)
        index = len(self.requests) - 1
        if index:
            last = payload["messages"][-1]
            assert last["role"] == "tool", "The real runtime did not return its tool result"
            self.results.append(json.loads(last["content"]))
        events: list[dict[str, Any]] = [
            {
                "type": "message_start",
                "id": "acceptance",
                "model_alias": "claude-default",
            }
        ]
        if index < len(self.tools):
            name, arguments = self.tools[index]
            call = {
                "index": 0,
                "id": f"acceptance-{index}",
                "name": name,
            }
            events.extend(
                [
                    {"type": "tool_call_delta", **call, "arguments_delta": json.dumps(arguments)},
                    {"type": "tool_call_complete", **call, "arguments": arguments},
                ]
            )
            reason = "tool_use"
        else:
            events.append({"type": "text_delta", "index": 0, "text": "Acceptance task complete"})
            reason = "end_turn"
            self.finished = True
        events.extend(
            [
                {"type": "usage", "input_tokens": 1, "output_tokens": 1},
                {"type": "message_stop", "stop_reason": reason},
            ]
        )
        sequence = EventSequence()
        for event in events:
            _EVENT.validate_python(event)
            sequence.accept(event)
        return httpx2.Response(
            200, headers={"content-type": "text/event-stream"}, stream=GatewayStream(events)
        )


DESKTOP_HOST_PROBE = "import socket; print(socket.gethostbyname('host.docker.internal'))"

RELAY_AUTH_PROBE = r"""
import base64
import os
import socket
import sys

address, session = sys.argv[1:]
with socket.create_connection((address, 8765), timeout=2) as relay:
    key = base64.b64encode(os.urandom(16)).decode()
    request = (
        f"GET /sessions/{session}/ws HTTP/1.1\r\nHost: {address}:8765\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Protocol: sa.runtime.v4\r\n"
        "Authorization: Bearer invalid-acceptance-test-token\r\n\r\n"
    )
    relay.sendall(request.encode())
    with relay.makefile("rb") as response:
        status = response.readline(256)
        assert status.startswith(b"HTTP/1.1 403 "), status
    print("PASS Desktop relay forwards authentication and rejects invalid bearer")
"""
