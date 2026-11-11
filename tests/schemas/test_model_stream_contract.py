"""Streaming requires v4 negotiation; older schemas remain strict and unchanged."""

import json
from pathlib import Path

import pytest
from supervisor.contracts import message_validator

ROOT = Path(__file__).resolve().parents[2] / "schemas"


@pytest.mark.parametrize("path", sorted((ROOT / "v4/examples").glob("*.json")))
def test_v4_examples_and_version_rejection(path: Path) -> None:
    message = json.loads(path.read_text("utf-8"))
    message_validator(4).validate(message)
    for version in (1, 2, 3):
        assert not message_validator(version).is_valid(message)


@pytest.mark.parametrize("field", ["token", "provider_key", "trace"])
def test_model_events_cannot_carry_control_metadata(field: str) -> None:
    message = json.loads((ROOT / "v4/examples/model.event.json").read_text("utf-8"))
    message["payload"][field] = "private"
    assert not message_validator(4).is_valid(message)
