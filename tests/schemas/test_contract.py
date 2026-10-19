"""Shared contract fixtures and fail-closed validation boundaries."""

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, SchemaError, ValidationError

from infra.scripts.validate_schemas import BASE_URI, DRAFT, SCHEMA_DIR, load_validators

REQUESTS = {
    "exec.request": "exec-request",
    "file.request": "file-request",
    "file.submit": "file-submit",
    "host.request": "host-request",
    "net.connect": "net-connect",
    "model.request": "model-request",
}
TYPES = {**REQUESTS, "verdict": "verdict", "event": "event", "heartbeat": "heartbeat"}


def example(kind: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads(
        (SCHEMA_DIR / "examples" / f"{kind}.json").read_text(encoding="utf-8")
    )
    return result


@pytest.fixture(scope="module")
def validators() -> dict[str, Draft202012Validator]:
    return load_validators()


@pytest.mark.parametrize("kind,payload_schema", TYPES.items())
def test_shared_examples(
    validators: dict[str, Draft202012Validator], kind: str, payload_schema: str
) -> None:
    message = example(kind)
    validators["message.schema.json"].validate(message)
    validators[f"{payload_schema}.schema.json"].validate(message["payload"])


def test_examples_cover_every_message_type(validators: dict[str, Draft202012Validator]) -> None:
    schema = validators["message.schema.json"].schema
    assert not isinstance(schema, bool)
    declared = schema["properties"]["type"]["enum"]
    assert set(declared) == set(TYPES)
    assert {path.stem for path in (SCHEMA_DIR / "examples").glob("*.json")} == set(TYPES)


@pytest.mark.parametrize("kind", TYPES)
@pytest.mark.parametrize("mutation", ["empty", "extra", "required"])
def test_payload_shape(
    validators: dict[str, Draft202012Validator], kind: str, mutation: str
) -> None:
    message = example(kind)
    if mutation == "empty":
        message["payload"] = {}
    elif mutation == "extra":
        message["payload"]["unexpected"] = True
    else:
        schema = validators[f"{TYPES[kind]}.schema.json"].schema
        assert not isinstance(schema, bool)
        required = schema["required"]
        for field in required:
            invalid = deepcopy(message)
            del invalid["payload"][field]
            assert not validators["message.schema.json"].is_valid(invalid), field
        return
    assert not validators["message.schema.json"].is_valid(message)


@pytest.mark.parametrize("kind", REQUESTS)
def test_audit_and_channel_share_request_payloads(
    validators: dict[str, Draft202012Validator], kind: str
) -> None:
    audit = example("event")["payload"]
    audit.update(event_type=kind, payload=example(kind)["payload"])
    validators["event.schema.json"].validate(audit)
    audit["payload"]["unexpected"] = True
    assert not validators["event.schema.json"].is_valid(audit)
    message = example(kind)
    message["payload"] = example("heartbeat")["payload"]
    assert not validators["message.schema.json"].is_valid(message)


@pytest.mark.parametrize(
    "field,value",
    [
        ("schema_version", 2),
        ("schema_version", "1"),
        ("schema_version", True),
        ("id", ""),
        ("id", "white space"),
        ("id", "trailing-newline\n"),
        ("session", ""),
        ("ts", "yesterday"),
        ("ts", "2026-02-30T12:00:00Z"),
        ("ts", "2026-10-16T12:00:00"),
        ("type", "exec.unknown"),
        ("token", "must-never-be-in-json"),
        ("payload", None),
    ],
)
def test_invalid_envelope(
    validators: dict[str, Draft202012Validator], field: str, value: Any
) -> None:
    message = example("exec.request")
    message[field] = value
    assert not validators["message.schema.json"].is_valid(message)


def test_requires_all_envelope_fields(validators: dict[str, Draft202012Validator]) -> None:
    message = example("exec.request")
    for field in message:
        invalid = deepcopy(message)
        del invalid[field]
        assert not validators["message.schema.json"].is_valid(invalid), field


@pytest.mark.parametrize("allow", [True, False])
def test_verdict_is_only_id_and_boolean(
    validators: dict[str, Draft202012Validator], allow: bool
) -> None:
    verdict = {"id": "request-1", "allow": allow}
    validator = validators["verdict.schema.json"]
    validator.validate(verdict)
    for secret_field in ("reason", "rule_hits", "judge", "source", "schema_version"):
        assert not validator.is_valid({**verdict, secret_field: "private"})
    for invalid in ("allow", "deny", 0, 1, None):
        assert not validator.is_valid({**verdict, "allow": invalid})


@pytest.mark.parametrize("payload", [{"content": ""}, {"patch": "--- a/a\n+++ b/a\n"}])
def test_file_submit_modes(
    validators: dict[str, Draft202012Validator], payload: dict[str, str]
) -> None:
    validators["file-submit.schema.json"].validate({"path": "/work/a", **payload})


@pytest.mark.parametrize("payload", [{}, {"content": "a", "patch": "diff"}, {"patch": ""}])
def test_rejects_ambiguous_file_submit(
    validators: dict[str, Draft202012Validator], payload: dict[str, str]
) -> None:
    assert not validators["file-submit.schema.json"].is_valid({"path": "/work/a", **payload})


@pytest.mark.parametrize(
    "kind,field,value",
    [
        ("exec.request", "command", ""),
        ("exec.request", "timeout_ms", 0),
        ("exec.request", "cwd", "/work\u0000/file"),
        ("file.request", "path", ""),
        ("file.submit", "content", 123),
        ("host.request", "timeout_ms", -1),
        ("host.request", "cwd", ""),
        ("net.connect", "port", 0),
        ("net.connect", "port", 65536),
        ("net.connect", "port", 443.5),
        ("net.connect", "protocol", "http"),
        ("net.connect", "host", "https://pypi.org"),
        ("net.connect", "host", "pypi.org:443"),
        ("net.connect", "host", "pypi.org\n"),
        ("model.request", "provider", "unknown"),
        ("model.request", "messages", []),
        ("model.request", "messages", [{"role": "root", "content": "hello"}]),
        ("model.request", "messages", [{"role": "tool", "content": "missing ID"}]),
        (
            "model.request",
            "messages",
            [{"role": "user", "content": "hello", "tool_call_id": "call-1"}],
        ),
        (
            "model.request",
            "messages",
            [{"role": "user", "content": "hello", "tool_calls": []}],
        ),
        ("heartbeat", "sequence", -1),
        ("heartbeat", "uptime_ms", -1),
        ("heartbeat", "component", "unknown"),
    ],
)
def test_payload_boundaries(
    validators: dict[str, Draft202012Validator], kind: str, field: str, value: Any
) -> None:
    message = example(kind)
    message["payload"][field] = value
    assert not validators["message.schema.json"].is_valid(message)


@pytest.mark.parametrize(
    "field,value",
    [
        ("hash", ""),
        ("prev_hash", "a" * 63),
        ("hash", "A" * 64),
        ("hash", "z" * 64),
        ("hash", "a" * 64 + "\n"),
        ("latency_ms", -0.1),
        ("latency_ms", None),
        ("source", "judge"),
        ("judge", {"verdict": "allow"}),
        ("final_verdict", True),
        ("event_type", "heartbeat"),
        ("schema_version", 2),
        ("rule_hits", ["rule-1", "rule-1"]),
    ],
)
def test_audit_boundaries(
    validators: dict[str, Draft202012Validator], field: str, value: Any
) -> None:
    audit = example("event")["payload"]
    audit[field] = value
    with pytest.raises(ValidationError):
        validators["event.schema.json"].validate(audit)


def test_manual_override_and_fractional_latency(
    validators: dict[str, Draft202012Validator],
) -> None:
    audit = example("event")["payload"]
    audit.update(source="override", final_verdict="allow", latency_ms=0.125)
    validators["event.schema.json"].validate(audit)


@pytest.mark.parametrize(
    "change",
    [
        {"$schema": "https://json-schema.org/draft-07/schema#"},
        {"$id": "https://saw.example/schemas/v2/test.schema.json"},
        {"type": "typo"},
        {"$ref": "missing.schema.json"},
        {"$defs": {"unused": {"$ref": "#/missing"}}},
    ],
)
def test_schema_checker_rejects_invalid_contracts(tmp_path: Path, change: dict[str, Any]) -> None:
    schema = {"$schema": DRAFT, "$id": BASE_URI + "test.schema.json", **change}
    (tmp_path / "test.schema.json").write_text(json.dumps(schema), encoding="utf-8")
    with pytest.raises((ValueError, SchemaError)):
        load_validators(tmp_path)


def test_schema_checker_rejects_empty_directory(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="No schemas"):
        load_validators(tmp_path)
