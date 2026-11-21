"""Validate the shared SA-7 resources without network retrieval."""

import json
from collections.abc import Iterator
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

REQUEST_TYPES = frozenset(
    {"exec.request", "file.request", "file.submit", "host.request", "net.connect", "model.request"}
)


def _schemas(directory: Traversable) -> Iterator[dict[str, Any]]:
    for path in directory.iterdir():
        if path.is_dir():
            yield from _schemas(path)
        elif path.name.endswith(".schema.json"):
            yield json.loads(path.read_text(encoding="utf-8"))


def message_validator(version: int = 1) -> Draft202012Validator:
    return _validator(f"https://saw.example/schemas/v{version}/message.schema.json")


def egress_message_validator() -> Draft202012Validator:
    return _validator("https://saw.example/schemas/v1/egress-message.schema.json")


def _validator(schema_id: str) -> Draft202012Validator:
    directory = files("supervisor").joinpath("_schemas")
    if not directory.is_dir():
        # Editable workspace builds read the very same files bundled into releases.
        directory = Path(__file__).resolve().parents[3] / "schemas"
    schemas = {schema["$id"]: schema for schema in _schemas(directory)}
    registry: Registry[Any] = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema)) for schema in schemas.values()
    )
    return Draft202012Validator(
        schemas[schema_id],
        registry=registry,
        format_checker=FormatChecker(formats=["date-time", "ipv4", "ipv6"]),
    )
