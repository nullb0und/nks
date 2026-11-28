"""Sandboxed Agent Workbench supervisor — the host-side control plane.

Owns the Docker container lifecycle, the localhost channel to the agent,
the policy engine, and the tamper-evident audit log. See README.md §3.2.
"""

import json
from importlib.resources import files
from pathlib import Path
from typing import Final


def _desktop_version() -> str:
    config = files(__name__).joinpath("_desktop_version.json")
    if not config.is_file():
        config = Path(__file__).resolve().parents[3] / "ui/src-tauri/tauri.conf.json"
    version = json.loads(config.read_text(encoding="utf-8"))["version"]
    if not isinstance(version, str):
        raise ValueError("Desktop version must be a string")
    return version


__version__: Final = _desktop_version()

__all__ = ["__version__"]
