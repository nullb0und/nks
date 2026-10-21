"""The negotiated v2 contract cannot silently widen strict v1."""

import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from infra.scripts.validate_schemas import SCHEMA_DIR, load_validators


@pytest.fixture(scope="module")
def contracts() -> dict[str, Draft202012Validator]:
    return load_validators()


@pytest.mark.parametrize("path", sorted((SCHEMA_DIR / "v2/examples").glob("*.json")))
def test_v2_examples_validate_only_on_negotiated_version(
    path: Path, contracts: dict[str, Draft202012Validator]
) -> None:
    message = json.loads(path.read_text(encoding="utf-8"))
    contracts["v2/message.schema.json"].validate(message)
    assert not contracts["message.schema.json"].is_valid(message)


@pytest.mark.parametrize(
    "field,value",
    [
        ("schema_version", 1),
        ("type", "event"),
        ("ts", "yesterday"),
        ("payload", {"id": "reply", "allow": False, "reason": "private"}),
        ("token", "not-allowed"),
    ],
)
def test_v2_rejects_protocol_and_metadata_leaks(
    field: str, value: Any, contracts: dict[str, Draft202012Validator]
) -> None:
    message = json.loads((SCHEMA_DIR / "v2/examples/verdict.json").read_text(encoding="utf-8"))
    message[field] = value
    assert not contracts["v2/message.schema.json"].is_valid(message)
