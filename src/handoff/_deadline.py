"""A per-acquisition monotonic deadline shared by transport and output."""

import time
from collections.abc import Callable
from .errors import Code, Refused


class Deadline:
    def __init__(
        self, clock: Callable[[], float] = time.monotonic, seconds: float = 300
    ) -> None:
        self.clock = clock
        self.end = clock() + seconds

    def remaining(self) -> float:
        seconds = self.end - self.clock()
        if seconds <= 0:
            raise Refused("acquisition deadline exceeded", code=Code.DEADLINE)
        return seconds
