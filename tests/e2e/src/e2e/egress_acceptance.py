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

NO_ROUTE = {"ENETUNREACH", "EHOSTUNREACH"}
DNS_FAILURES = {
    socket.EAI_AGAIN: "DNS_TEMPORARY_FAILURE",
    socket.EAI_NONAME: "DNS_NO_NAME",
    socket.EAI_FAIL: "DNS_RESOLVER_FAILURE",
}

def errno_name(error):
    if isinstance(error, TimeoutError) and error.errno in {None, errno.ETIMEDOUT}:
        return "TIMEOUT"
    return errno.errorcode.get(error.errno, type(error).__name__)

def tcp(ip, port):
    try:
        family, kind, protocol, _, address = socket.getaddrinfo(
            ip, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
            flags=socket.AI_NUMERICHOST,
        )[0]
    except socket.gaierror as error:
        return f"ADDRESS_ERROR:{error.errno}"
    try:
        sock = socket.socket(family, kind, protocol)
    except OSError as error:
        return "SOCKET_ERROR:" + errno_name(error)
    with sock:
        sock.settimeout(0.35)
        try:
            sock.connect(address)
        except OSError as error:
            return errno_name(error)
    return "CONNECTED"

def datagram(mode, ip, port):
    protocol = socket.IPPROTO_ICMP if mode == "icmp" else socket.IPPROTO_UDP
    payload = bytes.fromhex("0800f7fd00010001") if mode == "icmp" else b"route-check"
    try:
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, protocol)
    except OSError as error:
        return "SOCKET_ERROR:" + errno_name(error)
    with sender:
        try:
            sender.sendto(payload, (ip, port))
        except OSError as error:
            return errno_name(error)
    return "SENT"

def probe(check):
    label, mode, ip, port, expected = check
    if mode == "tcp":
        outcome = tcp(ip, port)
    elif mode == "dns":
        try:
            socket.getaddrinfo(ip, port, type=socket.SOCK_STREAM)
            outcome = "RESOLVED"
        except socket.gaierror as error:
            outcome = DNS_FAILURES.get(error.errno, f"DNS_ERROR:{error.errno}")
    elif mode in {"icmp", "udp"}:
        outcome = datagram(mode, ip, port)
    else:
        raise ValueError(f"Unknown probe mode {mode}")
    if expected == "optional-open" and outcome != "CONNECTED":
        # This is only an attempt to establish a witness, never isolation evidence.
        return None, f"INCONCLUSIVE {label} {ip}:{port} {outcome}"
    passed = outcome in {
        "route": NO_ROUTE,
        "controlled-unreachable": NO_ROUTE | {"TIMEOUT"},
        "closed": NO_ROUTE | {"ECONNREFUSED"},
        "controlled-closed": NO_ROUTE | {"ECONNREFUSED", "TIMEOUT"},
        "dns-observe": {*DNS_FAILURES.values(), "RESOLVED"},
        "dns-failed": set(DNS_FAILURES.values()),
        "dns-open": {"RESOLVED"},
        "open": {"CONNECTED"},
        "optional-open": {"CONNECTED"},
    }[expected]
    status = "OBSERVED" if passed and expected == "dns-observe" else ("PASS" if passed else "FAIL")
    return passed, f"{status} {label} {ip}:{port} {outcome}"

if __name__ == "__main__":
    checks = json.loads(sys.argv[1])
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(probe, checks))
    for _, message in results:
        print(message)
    sys.exit(1 if any(passed is False for passed, _ in results) else 0)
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

def connect(host, *, deny=False):
    with socket.create_connection((address, port), timeout=6) as proxy:
        request = f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode()
        start = time.perf_counter_ns()
        proxy.sendall(request)
        with proxy.makefile("rb") as response:
            status = response.readline(512)
            elapsed = (time.perf_counter_ns() - start) / 1_000_000
            if deny:
                assert status + response.read(1024) == (
                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                ), status
            else:
                assert status == b"HTTP/1.1 200 Connection Established\r\n", status
                assert response.readline(512) == b"\r\n"
        return elapsed

if mode == "denial":
    connect("pypi.org")
    print("PASS known allowed CONNECT through the same proxy")
    connect("example.com", deny=True)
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
