"""Validate that every JSON Schema under schemas/ is well-formed.

Used by `just schema-check` and CI. Stdlib only.

A schema file must:
- parse as JSON,
- declare a `$schema` (draft 2020-12 in this repo),
- declare an `$id` so the schemas can cross-reference each other.
"""

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = REPO_ROOT / "schemas"


def main() -> int:
    schemas = sorted(SCHEMA_DIR.glob("*.schema.json"))
    if not schemas:
        print(f"No schemas found in {SCHEMA_DIR}", file=sys.stderr)
        return 1

    failures: list[str] = []
    for path in schemas:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            failures.append(f"{path.name}: {exc}")
            continue
        if data.get("$schema") is None:
            failures.append(f"{path.name}: missing '$schema'")
        if data.get("$id") is None:
            failures.append(f"{path.name}: missing '$id'")

    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    if failures:
        return 1
    print(f"OK: {len(schemas)} schemas validated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
