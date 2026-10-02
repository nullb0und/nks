"""Smoke tests for the gateway package."""

import gateway


def test_version_is_exported() -> None:
    assert gateway.__version__ == "0.1.0"
