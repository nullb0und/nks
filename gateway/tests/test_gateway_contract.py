"""The public gateway request remains compatible with the shared SA-7 examples."""

import json
from pathlib import Path

from gateway.api.models import ChatRequest


def test_shared_model_request_example_round_trips() -> None:
    example = Path(__file__).resolve().parents[2] / "schemas" / "examples" / "model.request.json"
    payload = json.loads(example.read_text(encoding="utf-8"))["payload"]
    assert ChatRequest.model_validate(payload).model_dump(exclude_unset=True) == payload
