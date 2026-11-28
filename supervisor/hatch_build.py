"""Bundle the shared source schemas in both wheels and source distributions."""

from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        # The sdist carries its own copy; checkout builds use the shared directory.
        schema_dir = Path(self.root) / "schemas"
        if not (schema_dir / "mcp-tools.json").is_file():
            schema_dir = Path(self.root).parent / "schemas"
        schemas = sorted(schema_dir.rglob("*.schema.json"))
        if not schemas:
            raise RuntimeError("Shared JSON Schemas are missing")
        prefix = "schemas" if self.target_name == "sdist" else "supervisor/_schemas"
        for schema in schemas:
            relative = schema.relative_to(schema_dir).as_posix()
            build_data["force_include"][str(schema)] = f"{prefix}/{relative}"
        mcp_catalog = schema_dir / "mcp-tools.json"
        if not mcp_catalog.is_file():
            raise RuntimeError("MCP tool contract is missing")
        build_data["force_include"][str(mcp_catalog)] = f"{prefix}/{mcp_catalog.name}"

        catalog = Path(self.root) / "infra" / "docker" / "catalog.yaml"
        if not catalog.is_file():
            catalog = Path(self.root).parent / "infra" / "docker" / "catalog.yaml"
        if not catalog.is_file():
            raise RuntimeError("Image catalog is missing")
        destination = (
            "supervisor/_catalog.yaml"
            if self.target_name != "sdist"
            else "infra/docker/catalog.yaml"
        )
        build_data["force_include"][str(catalog)] = destination
        desktop_config = Path("ui/src-tauri/tauri.conf.json")
        desktop = Path(self.root) / desktop_config
        if not desktop.is_file():
            desktop = Path(self.root).parent / desktop_config
        destination = (
            desktop_config.as_posix()
            if self.target_name == "sdist"
            else "supervisor/_desktop_version.json"
        )
        build_data["force_include"][str(desktop)] = destination
