"""Validate the proxy role contract and its separation from agent messages."""

import json
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from infra.scripts.validate_schemas import SCHEMA_DIR, load_validators

TARGET = {
    "dest_host": "pypi.org",
    "dest_ip": "151.101.0.223",
    "port": 443,
    "protocol": "tcp",
    "sni": "pypi.org",
}
CONNECTION_ID = {"connection_id": "connection-1"}
PAYLOADS: dict[str, dict[str, Any]] = {
    "net.connect": {**TARGET, **CONNECTION_ID},
    "verdict": {"id": "request-1", "allow": False},
    "net.admission": {**TARGET, **CONNECTION_ID, "cached": True},
    "net.denial": {**CONNECTION_ID, "cached": False, "reason": "blocked_address"},
    "net.close": {
        **CONNECTION_ID,
        "cached": True,
        "bytes_up": 12,
        "bytes_down": 20,
        "duration_ms": 50,
    },
    "net.limit_exceeded": {**CONNECTION_ID, "cached": False},
    "net.audit.ack": {"id": "event-1", "accepted": True},
}


def message(kind: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "id": "message-1",
        "ts": "2026-11-19T12:00:00Z",
        "session": "01234567-89ab-cdef-0123-456789abcdef",
        "type": kind,
        "payload": PAYLOADS[kind].copy(),
    }


@pytest.fixture(scope="module")
def validators() -> dict[str, Draft202012Validator]:
    return load_validators()


@pytest.fixture(scope="module")
def egress(validators: dict[str, Draft202012Validator]) -> Draft202012Validator:
    return validators["egress-message.schema.json"]


@pytest.mark.parametrize("kind", PAYLOADS)
def test_egress_message_shapes(egress: Draft202012Validator, kind: str) -> None:
    good = message(kind)
    egress.validate(good)
    for field in PAYLOADS[kind]:
        invalid = message(kind)
        del invalid["payload"][field]
        assert not egress.is_valid(invalid), field
    good["payload"]["extra"] = True
    assert not egress.is_valid(good)


def test_plain_http_and_ipv6_address(egress: Draft202012Validator) -> None:
    request = message("net.connect")
    request["payload"].update(dest_host="2001:db8::1", dest_ip="2001:db8::1", port=80, sni=None)
    egress.validate(request)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 4),
        ("schema_version", True),
        ("schema_version", "1"),
        ("session", "another-session"),
        ("id", "a" * 129),
        ("id", "control\x00character"),
        ("ts", "2026-11-19T12:00:00." + "0" * 30 + "Z"),
        ("ts", "yesterday"),
        ("type", "exec.request"),
        ("payload", []),
        ("token", "in-transport-only"),
    ],
)
def test_invalid_envelope(egress: Draft202012Validator, field: str, value: object) -> None:
    request = message("net.connect")
    request[field] = value
    assert not egress.is_valid(request)


@pytest.mark.parametrize(
    ("kind", "field", "value"),
    [
        ("net.connect", "connection_id", "c" * 129),
        ("net.connect", "dest_host", "https://pypi.org"),
        ("net.connect", "dest_host", "pypi.org\n"),
        ("net.connect", "dest_host", ".".join(["a" * 63] * 4)),
        ("net.connect", "dest_ip", "pypi.org"),
        ("net.connect", "dest_ip", "fe80::1%eth0"),
        ("net.connect", "dest_ip", "0" * 46),
        ("net.connect", "dest_ip", 151),
        ("net.connect", "port", 0),
        ("net.connect", "port", 65536),
        ("net.connect", "port", "443"),
        ("net.connect", "port", 443.5),
        ("net.connect", "port", True),
        ("net.connect", "protocol", "udp"),
        ("net.connect", "sni", "a" * 254),
        ("net.connect", "sni", ""),
        ("net.connect", "sni", False),
        ("verdict", "allow", 1),
        ("verdict", "id", ""),
        ("net.admission", "cached", "true"),
        ("net.denial", "reason", "caller-supplied reason"),
        ("net.close", "bytes_up", -1),
        ("net.close", "bytes_down", 2**53),
        ("net.close", "duration_ms", 0.5),
        ("net.limit_exceeded", "cached", True),
        ("net.audit.ack", "accepted", "true"),
    ],
)
def test_invalid_payload_values(
    egress: Draft202012Validator, kind: str, field: str, value: object
) -> None:
    invalid = message(kind)
    invalid["payload"][field] = value
    assert not egress.is_valid(invalid)


@pytest.mark.parametrize("prefix", ["", "v3/", "v4/"])
def test_agent_net_connect_contract_is_unchanged(
    validators: dict[str, Draft202012Validator], prefix: str
) -> None:
    path = SCHEMA_DIR / prefix / "examples" / "net.connect.json"
    agent = json.loads(path.read_text(encoding="utf-8"))
    validator = validators[f"{prefix}message.schema.json"]
    validator.validate(agent)
    for field in ("dest_host", "dest_ip", "connection_id"):
        invalid = {**agent, "payload": {**agent["payload"], field: PAYLOADS["net.connect"][field]}}
        assert not validator.is_valid(invalid), field
    assert not validator.is_valid({**agent, "payload": PAYLOADS["net.connect"]})


@pytest.mark.skip(reason="Phase 3b implements proxy-role authentication and dispatch")
def test_proxy_cross_session_credentials_spec() -> None:
    """Reject session A's proxy token on B's endpoint and an A peer sending a B envelope."""


@pytest.mark.skip(reason="Phase 3b implements proxy-role authentication and dispatch")
def test_proxy_role_confusion_spec() -> None:
    """Reject agent/proxy token swaps and proxy-originated verdicts or audit acknowledgments."""
