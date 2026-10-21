"""Small shared assertions for actual supervisor/runtime process tests."""

import time
from typing import Any

import httpx2

AUTH = {"Authorization": "Bearer native-integration"}


def wait_stats(client: httpx2.Client, base: str, count: int) -> dict[str, Any]:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        stats: dict[str, Any] = client.get(base + "/runtime", headers=AUTH).json()
        if stats["heartbeats"] >= count:
            return stats
        time.sleep(0.025)
    raise AssertionError("Runtime heartbeat not observed")
