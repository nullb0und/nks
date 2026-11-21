"""Real Uvicorn egress listeners, WebSocket link and host audit over loopback."""

import asyncio
import json
import os
import stat
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter
from typing import Any
from uuid import UUID

import httpx2
import pytest
from fastapi import FastAPI
from supervisor.app import create_app
from supervisor.audit import verify
from supervisor.egress_channel import EgressChannelConfig, EgressEndpoint
from supervisor.policy.locations import PolicyLocations
from supervisor.runtime_v0 import envelope
from test_proxy import LOOPBACK, FakeResolver, eof, eventually, listen, port_of, shut, tls_hello
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosedError, InvalidStatus

from egress.link import WebSocketLink
from egress.proxy import Proxy, dial_ipv4
from egress.settings import ProxySettings
from supervisor import egress_channel

pytestmark = pytest.mark.anyio
PRESETS = Path(egress_channel.__file__).parent / "presets"
HELLO = tls_hello("pypi.org")
REPLY = b"upstream bytes"
CONTROL = {"Authorization": "Bearer test-control-token"}


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@dataclass
class Control:
    app: FastAPI
    client: httpx2.AsyncClient
    endpoints: list[EgressEndpoint]
    root: Path

    async def session(self, policy: str | None = "balanced") -> "Session":
        options = {} if policy is None else {"policy_ref": policy}
        response = await self.client.post("/sessions", headers=CONTROL, json=options)
        assert response.status_code == 201, response.text
        body = response.json()
        assert not {"egress_token", "token_file", "egress_port"} & body.keys()
        endpoint = self.endpoints[-1]
        sid = str(endpoint.session_id)
        assert body["id"] == sid
        assert body["runtime_token"] != endpoint.token_file.read_text()
        assert (
            await self.client.post(f"/sessions/{sid}/start", headers=CONTROL)
        ).status_code == 200
        return Session(
            endpoint,
            body["runtime_token"],
            body["runtime_port"],
            self.client,
            self.root / "audit/sessions" / sid / "audit.jsonl",
        )


@dataclass
class Session:
    endpoint: EgressEndpoint
    agent_token: str
    agent_port: int
    control: httpx2.AsyncClient
    trail: Path

    async def stop(self) -> None:
        response = await self.control.post(
            f"/sessions/{self.endpoint.session_id}/stop", headers=CONTROL
        )
        assert response.status_code == 200, response.text

    def records(self, kind: str) -> list[dict[str, Any]]:
        return [
            row["event"]
            for line in self.trail.read_text().splitlines(keepends=True)
            if line.endswith("\n") and (row := json.loads(line))["event"]["type"] == kind
        ]


@asynccontextmanager
async def supervisor(root: Path, *, unix: bool = False) -> AsyncIterator[Control]:
    endpoints: list[EgressEndpoint] = []
    app = create_app(
        "test-control-token",
        audit_root=root / "audit",
        policy_locations=PolicyLocations(root / "audit", PRESETS),
        egress_config=EgressChannelConfig(root / "eg", unix, "127.0.0.1", endpoints.append),
    )
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url="http://127.0.0.1:8120",
            trust_env=False,
        ) as client,
    ):
        yield Control(app, client, endpoints, root)


@asynccontextmanager
async def real_link(
    endpoint: EgressEndpoint, *, deadline: float = 1
) -> AsyncIterator[WebSocketLink]:
    link = WebSocketLink(
        endpoint.url,
        endpoint.session_id,
        endpoint.token_file,
        socket_path=endpoint.socket_path,
        deadline=deadline,
    )
    link.start()
    try:
        try:
            await asyncio.wait_for(link.wait_connected(), timeout=3)
        except TimeoutError as error:
            raise AssertionError(f"Egress link did not connect: {link.last_error}") from error
        yield link
    finally:
        await link.close()


@asynccontextmanager
async def real_proxy(
    endpoint: EgressEndpoint,
    link: WebSocketLink,
    upstream_port: int,
    *,
    deadline: float = 1,
) -> AsyncIterator[int]:
    async def dial(_ip: object, _port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await dial_ipv4(LOOPBACK, upstream_port)

    proxy = Proxy(
        ProxySettings(
            LOOPBACK,
            endpoint.session_id,
            endpoint.token_file.read_text(),
            port=0,
            verdict_deadline=deadline,
        ),
        link,
        resolver=FakeResolver(),
        dial=dial,
    )
    port = port_of(await proxy.start())
    try:
        yield port
    finally:
        await proxy.close()


async def origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    assert await reader.readexactly(len(HELLO)) == HELLO
    writer.write(REPLY)
    await writer.drain()


async def held_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    assert await reader.readexactly(len(HELLO)) == HELLO
    writer.write(REPLY)
    await writer.drain()
    await reader.read()


async def connect_request(
    port: int,
    *,
    host: str = "pypi.org",
    upstream_port: int = 443,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]:
    reader, writer = await asyncio.open_connection(str(LOOPBACK), port)
    writer.write(f"CONNECT {host}:{upstream_port} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    return reader, writer, await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)


async def admitted(
    port: int,
    *,
    end: bool = True,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer, status = await connect_request(port)
    assert status.startswith(b"HTTP/1.1 200 ")
    writer.write(HELLO)
    if end:
        writer.write_eof()
        assert await eof(reader) == REPLY
        await shut(writer)
    else:
        assert await asyncio.wait_for(reader.readexactly(len(REPLY)), 3) == REPLY
    return reader, writer


@pytest.mark.parametrize(
    "unix",
    [
        False,
        pytest.param(
            True,
            marks=pytest.mark.skipif(
                os.name == "nt",
                reason="Native Linux egress Unix socket",
            ),
        ),
    ],
)
async def test_real_proxy_with_preset_audit_chain_and_cached_verdict(
    tmp_path: Path, unix: bool
) -> None:
    async with supervisor(tmp_path, unix=unix) as control, listen(origin) as upstream:
        session = await control.session()
        endpoint = session.endpoint
        if unix:
            assert endpoint.socket_path is not None and endpoint.socket_path.is_socket()
            assert stat.S_IMODE(endpoint.socket_path.parent.stat().st_mode) == 0o700
        async with real_link(endpoint) as link, real_proxy(endpoint, link, upstream) as port:
            await admitted(port)
            await admitted(port)
            for host, destination_port in [("example.net", 443), ("pypi.org", 8443)]:
                reader, writer, status = await connect_request(
                    port, host=host, upstream_port=destination_port
                )
                assert status.startswith(b"HTTP/1.1 403 ") and await eof(reader) == b""
                await shut(writer)
            await eventually(lambda: len(session.records("net.close")) == 2)
        await session.stop()
    verdicts = session.records("policy.verdict")
    assert [event["allow"] for event in verdicts] == [True, False, False]
    assert verdicts[0]["payload"]["dest_ip"] == "93.184.216.34"
    admissions = session.records("net.admission")
    assert [item["cached"] for item in admissions] == [False, True]
    assert verdicts[0]["payload"]["connection_id"] == admissions[0]["connection_id"]
    assert {
        event["connection_id"]: (event["bytes_up"], event["bytes_down"])
        for event in session.records("net.close")
    } == {event["connection_id"]: (len(HELLO), len(REPLY)) for event in admissions}
    assert verify(session.trail, anchor=True).valid


async def test_real_proxy_defaults_to_deny_without_policy_ref(tmp_path: Path) -> None:
    async with supervisor(tmp_path) as control, listen(origin) as upstream:
        session = await control.session(policy=None)
        async with (
            real_link(session.endpoint) as link,
            real_proxy(session.endpoint, link, upstream) as port,
        ):
            _, writer, status = await connect_request(port)
            assert status.startswith(b"HTTP/1.1 403 ")
            await shut(writer)
        await session.stop()
        assert [event["allow"] for event in session.records("policy.verdict")] == [False]


async def test_cached_proxy_admission_times_out_without_audit_ack(tmp_path: Path) -> None:
    async with supervisor(tmp_path) as control, listen(origin) as upstream:
        session = await control.session()
        endpoint = session.endpoint
        async with (
            real_link(endpoint, deadline=0.35) as link,
            real_proxy(
                endpoint,
                link,
                upstream,
                deadline=0.4,
            ) as port,
        ):
            await admitted(port)
            await eventually(lambda: bool(session.records("net.close")))
            role = control.app.state.egress_channels[endpoint.session_id]
            await role.writer.close()
            start = perf_counter()
            _, writer, status = await connect_request(port)
            await shut(writer)
            assert status.startswith(b"HTTP/1.1 403 ") and perf_counter() - start >= 0.3
            assert (
                len(session.records("net.admission")) == len(session.records("policy.verdict")) == 1
            )


async def test_real_policy_reload_flushes_cached_allows(tmp_path: Path) -> None:
    custom = tmp_path / "audit/policies/demo.yaml"
    custom.parent.mkdir(parents=True)
    custom.write_text((PRESETS / "balanced.yaml").read_text())
    async with supervisor(tmp_path) as control, listen(origin) as upstream:
        session = await control.session("demo")
        async with (
            real_link(session.endpoint) as link,
            real_proxy(session.endpoint, link, upstream) as port,
        ):
            await admitted(port)
            service = control.app.state.policy_reload_services[session.endpoint.session_id]
            await service.wait_until_watching()
            generation = link.cache_generation
            custom.write_text(
                "version: 1\npreset: strict\nhard_deny: []\nallow: []\n"
                "host_tools: {default: deny, allow: []}\ndefault: deny\n"
            )
            await eventually(lambda: link.cache_generation > generation)
            _, writer, status = await connect_request(port)
            await shut(writer)
            assert status.startswith(b"HTTP/1.1 403 ")
        await session.stop()
        assert [event["allow"] for event in session.records("policy.verdict")] == [True, False]


def auth(token: str) -> dict[str, Any]:
    return {
        "additional_headers": {"Authorization": f"Bearer {token}"},
        "subprotocols": ["sa.egress.v1"],
        "proxy": None,
    }


def audit_message(session_id: UUID, **fields: Any) -> dict[str, Any]:
    return envelope(
        session_id,
        "net.denial",
        {
            "connection_id": "test-connection",
            "cached": False,
            "reason": "blocked_address",
            **fields,
        },
        version=1,
    )


async def test_proxy_cross_session_credentials_spec(tmp_path: Path) -> None:
    async with supervisor(tmp_path / "a") as first, supervisor(tmp_path / "b") as second:
        a, b = (await first.session()).endpoint, (await second.session()).endpoint
        with pytest.raises(InvalidStatus) as refused:
            await connect(b.url, **auth(a.token_file.read_text()))
        assert refused.value.response.status_code == 403
        async with connect(a.url, **auth(a.token_file.read_text())) as socket:
            await socket.send(json.dumps(audit_message(b.session_id)))
            with pytest.raises(ConnectionClosedError) as closed:
                await socket.recv()
            assert closed.value.rcvd and closed.value.rcvd.code == 1008


async def test_proxy_role_confusion_spec(tmp_path: Path) -> None:
    async with supervisor(tmp_path) as control:
        session = await control.session()
        endpoint = session.endpoint
        token = endpoint.token_file.read_text()
        for url, credential in [
            (endpoint.url, session.agent_token),
            (f"ws://127.0.0.1:{session.agent_port}/sessions/{endpoint.session_id}/ws", token),
        ]:
            with pytest.raises(InvalidStatus) as refused:
                await connect(url, **auth(credential))
            assert refused.value.response.status_code == 403
        for kind, payload in [
            ("verdict", {"id": "unrequested", "allow": True}),
            ("net.audit.ack", {"id": "unrequested", "accepted": True}),
            ("cache.flush", {}),
        ]:
            async with connect(endpoint.url, **auth(token)) as socket:
                await socket.send(
                    json.dumps(envelope(endpoint.session_id, kind, payload, version=1))
                )
                with pytest.raises(ConnectionClosedError) as closed:
                    await socket.recv()
                assert closed.value.rcvd and closed.value.rcvd.code == 1008


async def test_second_proxy_connection_reconnects_with_bounded_frames(tmp_path: Path) -> None:
    async with supervisor(tmp_path) as control:
        endpoint = (await control.session()).endpoint
        first = await connect(endpoint.url, **auth(endpoint.token_file.read_text()))
        link = WebSocketLink(endpoint.url, endpoint.session_id, endpoint.token_file, deadline=1)
        link.start()
        try:
            await eventually(lambda: link.last_error is not None)
            assert link.last_error is not None and link.last_error.status_code == 403
            assert isinstance(link.last_error.__cause__, InvalidStatus)
            await first.close()
            await asyncio.wait_for(link.wait_connected(), 3)
            event = audit_message(endpoint.session_id, dropped_events=3)
            ack = await link.send_audit(event, True)
            assert isinstance(ack, dict) and ack["payload"]["id"] == event["id"]
            with pytest.raises(RuntimeError, match="4096 bytes"):
                await link.send_audit(event | {"extra": "x" * 4100}, False)
        finally:
            await link.close()
            await first.close()
        async with connect(endpoint.url, **auth(endpoint.token_file.read_text())) as socket:
            await socket.send("x" * 4097)
            with pytest.raises(ConnectionClosedError) as closed:
                await socket.recv()
            assert closed.value.rcvd and closed.value.rcvd.code == 1009


async def test_session_stop_records_interrupted_admission(tmp_path: Path) -> None:
    async with supervisor(tmp_path) as control, listen(held_origin) as upstream:
        session = await control.session()
        async with (
            real_link(session.endpoint) as link,
            real_proxy(session.endpoint, link, upstream) as port,
        ):
            reader, writer = await admitted(port, end=False)
            await session.stop()
            assert await eof(reader) == b""
            await shut(writer)
        records = session.records("net.close")
        assert (
            len(records) == 1
            and records[0]["interrupted"]
            and records[0]["reason"] == "session_stop"
        )
        assert verify(session.trail, anchor=True).valid


async def test_real_link_cached_admission_microbenchmark(tmp_path: Path) -> None:
    async with supervisor(tmp_path) as control, listen(origin) as upstream:
        session = await control.session()
        async with (
            real_link(session.endpoint) as link,
            real_proxy(session.endpoint, link, upstream) as port,
        ):
            await admitted(port)
            samples = []
            for _ in range(100):
                reader, writer = await asyncio.open_connection(str(LOOPBACK), port)
                start = perf_counter()
                writer.write(b"CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org\r\n\r\n")
                status = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
                assert status.startswith(b"HTTP/1.1 200 ")
                samples.append((perf_counter() - start) * 1000)
                await shut(writer)
            print(f"cached real-link admission p95={sorted(samples)[94]:.3f} ms (n=100)")
        await session.stop()
        assert len(session.records("policy.verdict")) == 1
        assert sum(record["cached"] for record in session.records("net.admission")) == 100
        assert verify(session.trail, anchor=True).valid


@asynccontextmanager
async def peer_process(*args: str) -> AsyncIterator[tuple[asyncio.subprocess.Process, int]]:
    script = Path(__file__).with_name("_egress_peer.py")
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        str(script),
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "PYTHONPATH": str(script.resolve().parents[2])},
    )
    assert process.stdout is not None and process.stderr is not None
    try:
        line = await asyncio.wait_for(process.stdout.readline(), 8)
        if not line:
            await process.wait()
            pytest.fail((await process.stderr.read()).decode())
        yield process, int(line)
    finally:
        if process.returncode is None:
            process.kill()
        await process.wait()


async def test_supervisor_process_killed_mid_tunnel(tmp_path: Path) -> None:
    async with (
        peer_process("supervisor", str(tmp_path)) as (process, control_port),
        listen(held_origin) as upstream,
    ):
        async with httpx2.AsyncClient(
            base_url=f"http://127.0.0.1:{control_port}",
            trust_env=False,
        ) as client:
            created = await client.post(
                "/sessions", headers=CONTROL, json={"policy_ref": "balanced"}
            )
            assert created.status_code == 201
            session_id = UUID(created.json()["id"])
            settings = json.loads((tmp_path / "endpoint.json").read_text())
            endpoint = EgressEndpoint(
                session_id, settings["url"], Path(settings["token_file"]), None
            )
            assert (
                await client.post(f"/sessions/{session_id}/start", headers=CONTROL)
            ).status_code == 200
        async with real_link(endpoint) as link, real_proxy(endpoint, link, upstream) as port:
            reader, writer = await admitted(port, end=False)
            process.kill()
            await process.wait()
            assert await eof(reader) == b""
            await shut(writer)
            _, new_writer, status = await connect_request(port)
            assert status.startswith(b"HTTP/1.1 403 ")
            await shut(new_writer)


async def test_proxy_process_killed_records_interrupted_close(tmp_path: Path) -> None:
    async with supervisor(tmp_path) as control, listen(held_origin) as upstream:
        session = await control.session()
        endpoint = session.endpoint
        async with peer_process(
            "proxy",
            endpoint.url,
            str(endpoint.session_id),
            str(endpoint.token_file),
            str(upstream),
        ) as (process, port):
            reader, writer = await admitted(port, end=False)
            process.kill()
            await process.wait()
            assert await eof(reader) == b""
            await shut(writer)
            await eventually(lambda: bool(session.records("net.close")))
        await session.stop()
        records = session.records("net.close")
        assert (
            len(records) == 1 and records[0]["interrupted"] and records[0]["reason"] == "link_lost"
        )
        assert "bytes_up" not in records[0] and "bytes_down" not in records[0]
        assert verify(session.trail, anchor=True).valid


async def test_proxy_reports_best_effort_backlog_loss_to_real_audit_writer(tmp_path: Path) -> None:
    from egress.proxy import _AUDIT_PENDING

    async with supervisor(tmp_path) as control:
        session = await control.session()
        endpoint = session.endpoint
        async with real_link(endpoint) as link:
            proxy = Proxy(
                ProxySettings(LOOPBACK, endpoint.session_id, endpoint.token_file.read_text()),
                link,
            )
            for _ in range(_AUDIT_PENDING + 2):
                proxy._audit("net.denial", audit_message(endpoint.session_id)["payload"])
            await eventually(lambda: bool(session.records("net.audit_gap")))
            await eventually(lambda: not proxy._audit_tasks)
            await proxy.close()
        await session.stop()
        assert [event["dropped_events"] for event in session.records("net.audit_gap")] == [2]
        assert verify(session.trail, anchor=True).valid
