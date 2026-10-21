"""Bundle the shared source schemas in both wheels and source distributions."""

from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        # The sdist carries its own copy; checkout builds use the shared directory.
        schema_dir = Path(self.root) / "schemas"
        if not schema_dir.is_dir():
            schema_dir = Path(self.root).parent / "schemas"
        schemas = sorted(schema_dir.rglob("*.schema.json"))
        if not schemas:
            raise RuntimeError("Shared JSON Schemas are missing")
        prefix = "schemas" if self.target_name == "sdist" else "supervisor/_schemas"
        for schema in schemas:
            relative = schema.relative_to(schema_dir).as_posix()
            build_data["force_include"][str(schema)] = f"{prefix}/{relative}"
