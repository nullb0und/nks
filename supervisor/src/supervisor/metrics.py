"""Small bounded, best-effort in-process metrics for request decisions."""

import math
import threading
from collections import deque
from time import monotonic
from typing import Any


class RequestMetrics:
    """Bounded counters and recent samples; recording drops rather than waits."""

    def __init__(
        self, *, latency_capacity: int = 4096, request_window_capacity: int = 4096
    ) -> None:
        if latency_capacity < 1 or request_window_capacity < 1:
            raise ValueError("metric capacities must be positive")
        self._lock = threading.Lock()
        self._latencies: deque[float] = deque(maxlen=latency_capacity)
        self._request_times: deque[float] = deque(maxlen=request_window_capacity)
        self._total_requests = 0
        self._decision_count = 0
        self._denied_requests = 0
        self._ignored_duplicates = 0
        self._window_seconds = 1.0

    def record_decision(self, allow: bool, latency_ms: float) -> None:
        try:
            if not self._lock.acquire(blocking=False):
                return
            try:
                now = monotonic()
                self._total_requests += 1
                self._decision_count += 1
                self._denied_requests += not allow
                self._latencies.append(max(0.0, float(latency_ms)))
                self._request_times.append(now)
            finally:
                self._lock.release()
        except Exception:
            return

    def record_duplicate(self) -> None:
        try:
            if not self._lock.acquire(blocking=False):
                return
            try:
                self._total_requests += 1
                self._ignored_duplicates += 1
                self._request_times.append(monotonic())
            finally:
                self._lock.release()
        except Exception:
            return

    @staticmethod
    def _percentile(values: list[float], percentile: float) -> float:
        if not values:
            return 0.0
        ordered = sorted(values)
        index = max(0, math.ceil(percentile * len(ordered)) - 1)
        return ordered[index]

    def snapshot(self) -> dict[str, Any]:
        try:
            with self._lock:
                now = monotonic()
                cutoff = now - self._window_seconds
                samples = list(self._latencies)
                total = self._total_requests
                decisions = self._decision_count
                denied = self._denied_requests
                duplicates = self._ignored_duplicates
                requests_per_second = (
                    sum(event_time >= cutoff for event_time in self._request_times)
                    / self._window_seconds
                )
            return {
                "total_requests": total,
                "decision_count": decisions,
                "denied_requests": denied,
                "deny_rate": denied / decisions if decisions else 0.0,
                "ignored_duplicates": duplicates,
                "requests_per_second": requests_per_second,
                "latency_samples": len(samples),
                "decision_latency_ms": {
                    "p50": self._percentile(samples, 0.50),
                    "p95": self._percentile(samples, 0.95),
                    "p99": self._percentile(samples, 0.99),
                },
            }
        except Exception:
            return {
                "total_requests": 0,
                "decision_count": 0,
                "denied_requests": 0,
                "deny_rate": 0.0,
                "ignored_duplicates": 0,
                "requests_per_second": 0.0,
                "latency_samples": 0,
                "decision_latency_ms": {"p50": 0.0, "p95": 0.0, "p99": 0.0},
            }
