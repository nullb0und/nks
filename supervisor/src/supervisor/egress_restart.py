"""Bounded, monotonic restart budget for a session's egress service."""

from collections import deque
from collections.abc import Callable
from time import monotonic


class RestartBudget:
    def __init__(self, clock: Callable[[], float] = monotonic) -> None:
        self.clock = clock
        self.attempts: deque[float] = deque()

    def delay(self) -> float | None:
        now = self.clock()
        while self.attempts and self.attempts[0] <= now - 300:
            self.attempts.popleft()
        if len(self.attempts) >= 5:
            return None
        return (0.5, 1.0, 2.0)[min(len(self.attempts), 2)]

    def attempted(self) -> None:
        self.attempts.append(self.clock())
