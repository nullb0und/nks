"""Sandboxed Agent Workbench gateway — the model gateway service.

Holds provider credentials and exposes OpenAI / Gemini / Anthropic behind one
internal interface, with per-user auth, rate limits and usage metering.
See README.md §3.5.
"""

from typing import Final

__version__: Final = "0.1.0"

__all__ = ["__version__"]
