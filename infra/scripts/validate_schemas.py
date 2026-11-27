"""Check the shared contract and examples offline; used by CI and contract tests."""

import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = REPO_ROOT / "schemas"
DRAFT = "https://json-schema.org/draft/2020-12/schema"
BASE_URI = "https://saw.example/schemas/v1/"


def references(value: Any) -> Iterator[str]:
    """Visit references, including those in otherwise unused definitions."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "$ref" and isinstance(item, str):
                yield item
            else:
                yield from references(item)
    elif isinstance(value, list):
        for item in value:
            yield from references(item)


def load_validators(schema_dir: Path = SCHEMA_DIR) -> dict[str, Draft202012Validator]:
    """Check metaschemas and local references, then build format-aware validators."""
    paths = sorted(schema_dir.rglob("*.schema.json"))
    if not paths:
        raise ValueError(f"No schemas found in {schema_dir}")
    schemas: dict[str, Any] = {}
    resources: list[tuple[str, Resource[Any]]] = []
    for path in paths:
        schema = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(schema, dict) or schema.get("$schema") != DRAFT:
            raise ValueError(f"{path.name}: expected draft 2020-12 '$schema'")
        relative = path.relative_to(schema_dir).as_posix()
        expected_id = (
            BASE_URI.removesuffix("v1/") + relative
            if relative.startswith(("v2/", "v3/", "v4/", "v5/"))
            else BASE_URI + relative
        )
        if schema.get("$id") != expected_id:
            raise ValueError(f"{path.name}: expected versioned '$id' {expected_id}")
        Draft202012Validator.check_schema(schema)
        schemas[relative] = schema
        resources.append((schema["$id"], Resource.from_contents(schema)))

    # No retrieval callback: unresolved references fail instead of using the network.
    registry: Registry[Any] = Registry().with_resources(resources)
    for name, schema in schemas.items():
        resolver = registry.resolver(schema["$id"])
        for reference in references(schema):
            try:
                resolver.lookup(reference)
            except Exception as exc:
                raise ValueError(f"{name}: unresolved reference {reference}") from exc

    return {
        name: Draft202012Validator(
            schema,
            registry=registry,
            format_checker=FormatChecker(formats=["date-time", "ipv4", "ipv6"]),
        )
        for name, schema in schemas.items()
    }


def main() -> int:
    try:
        validators = load_validators()
        examples = sorted(SCHEMA_DIR.rglob("examples/*.json"))
        if not examples:
            raise ValueError("No contract examples found")
        for path in examples:
            instance = json.loads(path.read_text(encoding="utf-8"))
            try:
                prefix = path.relative_to(SCHEMA_DIR).parts[0]
                key = (
                    f"{prefix}/message.schema.json"
                    if prefix in {"v2", "v3", "v4", "v5"}
                    else "message.schema.json"
                )
                validators[key].validate(instance)
            except Exception as exc:
                raise ValueError(f"{path.name}: {exc}") from exc
    except Exception as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    print(f"OK: {len(validators)} schemas and {len(examples)} examples validated (offline)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
