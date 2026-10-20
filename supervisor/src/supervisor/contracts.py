"""Validate the shared SA-7 resources without network retrieval."""

import json
from importlib.resources import files
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

REQUEST_TYPES = frozenset(
    {"exec.request", "file.request", "file.submit", "host.request", "net.connect", "model.request"}
)


def message_validator() -> Draft202012Validator:
    directory = files("supervisor").joinpath("_schemas")
    if not directory.is_dir():
        # Editable workspace builds read the very same files bundled into releases.
        directory = Path(__file__).resolve().parents[3] / "schemas"
    schemas = {
        path.name: json.loads(path.read_text(encoding="utf-8"))
        for path in directory.iterdir()
        if path.name.endswith(".schema.json")
    }
    registry: Registry[Any] = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema)) for schema in schemas.values()
    )
    return Draft202012Validator(
        schemas["message.schema.json"],
        registry=registry,
        format_checker=FormatChecker(formats=["date-time", "ipv4", "ipv6"]),
    )
