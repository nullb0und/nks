"""Smoke tests for the supervisor package."""

import supervisor


def test_version_is_exported() -> None:
    assert supervisor.__version__ == "0.1.0"
