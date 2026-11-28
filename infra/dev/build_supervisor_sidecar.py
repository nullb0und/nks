"""Build the production supervisor as a native Tauri sidecar executable."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUPERVISOR_PROJECT = ROOT / "supervisor" / "pyproject.toml"
SCHEMA_DIR = ROOT / "schemas"
CATALOG = ROOT / "infra" / "docker" / "catalog.yaml"
PRESETS = ROOT / "supervisor" / "src" / "supervisor" / "presets"
TAURI_DIR = ROOT / "ui" / "src-tauri"
BUILD_DIR = TAURI_DIR / "target" / "supervisor-sidecar-build"
BIN_DIR = TAURI_DIR / "binaries"


def host_triple() -> str:
    result = subprocess.run(
        ["rustc", "--print", "host-tuple"], check=True, capture_output=True, text=True
    )
    triple = result.stdout.strip()
    if platform.system() == "Linux" and triple.endswith("-unknown-linux-gnu"):
        return triple
    if platform.system() == "Windows" and triple.endswith("-pc-windows-msvc"):
        return triple
    raise RuntimeError(f"Unsupported native sidecar target: {triple}")


def stage_data(stage: Path, catalog: Path = CATALOG) -> list[str]:
    package_data = stage / "supervisor"
    schemas_target = package_data / "_schemas"
    schemas_target.mkdir(parents=True)
    shutil.copy2(catalog, package_data / "_catalog.yaml")
    shutil.copy2(TAURI_DIR / "tauri.conf.json", package_data / "_desktop_version.json")
    presets_target = package_data / "presets"
    presets_target.mkdir()

    data_args: list[str] = []
    separator = os.pathsep
    data_args.extend(
        [
            "--add-data",
            f"{package_data / '_catalog.yaml'}{separator}supervisor",
            "--add-data",
            f"{package_data / '_desktop_version.json'}{separator}supervisor",
        ]
    )
    schemas = sorted(SCHEMA_DIR.rglob("*.schema.json"))
    if not schemas:
        raise RuntimeError(f"No shared JSON Schemas were found under {SCHEMA_DIR}")
    for schema in [*schemas, SCHEMA_DIR / "mcp-tools.json"]:
        relative = schema.relative_to(SCHEMA_DIR)
        destination = schemas_target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(schema, destination)
        schema_parent = (Path("_schemas") / relative.parent).as_posix()
        data_args.extend(["--add-data", f"{destination}{separator}supervisor/{schema_parent}"])
    for preset in sorted(PRESETS.glob("*.yaml")):
        destination = presets_target / preset.name
        shutil.copy2(preset, destination)
        data_args.extend(["--add-data", f"{destination}{separator}supervisor/presets"])
    return data_args


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=CATALOG)
    options = parser.parse_args()
    if sys.version_info[:2] != (3, 12):
        raise RuntimeError("Build the frozen supervisor with Python 3.12")
    with SUPERVISOR_PROJECT.open("rb") as file:
        project = tomllib.load(file)
    entrypoint = project["project"]["scripts"].get("saw-supervisor")
    if not entrypoint or ":" not in entrypoint:
        raise RuntimeError("The saw-supervisor console entry point is missing")
    module, function = entrypoint.split(":", maxsplit=1)
    if "." in function:
        raise RuntimeError("Dotted console entry point callables are not supported")

    triple = host_triple()
    name = f"supervisor-{triple}"
    if platform.system() == "Windows":
        name += ".exe"
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    entry_script = BUILD_DIR / "saw_supervisor_entry.py"
    entry_script.write_text(
        f'from {module} import {function}\n\nif __name__ == "__main__":\n    {function}()\n',
        encoding="utf-8",
    )

    with tempfile.TemporaryDirectory(prefix="saw-supervisor-data-") as temporary:
        data_args = stage_data(Path(temporary), options.catalog)
        command = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--onefile",
            "--console",
            "--noupx",
            "--name",
            name,
            "--distpath",
            str(BIN_DIR),
            "--workpath",
            str(BUILD_DIR / "work"),
            "--specpath",
            str(BUILD_DIR),
            "--collect-submodules",
            "supervisor",
            "--collect-submodules",
            "uvicorn",
            "--collect-submodules",
            "websockets",
            "--collect-submodules",
            "docker",
            "--collect-submodules",
            "jsonschema",
            "--collect-submodules",
            "rfc3339_validator",
            "--collect-submodules",
            "detect_secrets.plugins",
            *data_args,
            str(entry_script),
        ]
        subprocess.run(command, check=True, cwd=ROOT)

    output = BIN_DIR / name
    if not output.is_file():
        raise RuntimeError(f"PyInstaller did not create the expected sidecar: {output}")
    print(f"Built production sidecar: {output}")


if __name__ == "__main__":
    main()
