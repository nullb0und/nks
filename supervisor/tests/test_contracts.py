"""The runtime uses the shared SA-7 definitions, including their references."""

import json
from pathlib import Path

import pytest
from supervisor.contracts import message_validator

SCHEMAS = Path(__file__).resolve().parents[2] / "schemas"


@pytest.mark.parametrize(
    "path", sorted((SCHEMAS / "examples").glob("*.json")), ids=lambda p: p.stem
)
def test_portable_contract_examples(path: Path) -> None:
    message_validator().validate(json.loads(path.read_text(encoding="utf-8")))


def test_runtime_schema_is_the_shared_source() -> None:
    expected = json.loads((SCHEMAS / "message.schema.json").read_text(encoding="utf-8"))
    assert message_validator().schema == expected
