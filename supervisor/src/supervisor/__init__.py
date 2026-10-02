"""Sandboxed Agent Workbench supervisor — the host-side control plane.

Owns the Docker container lifecycle, the localhost channel to the agent,
the policy engine, and the tamper-evident audit log. See README.md §3.2.
"""

from typing import Final

__version__: Final = "0.1.0"

__all__ = ["__version__"]
