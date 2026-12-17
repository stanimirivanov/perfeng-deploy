"""Bound encryption-pipe backpressure by the acquisition deadline."""

import os
import select
from contextlib import contextmanager
from collections.abc import Generator
from ._deadline import Deadline
from .errors import Code, Refused


class Pipe:
    def __init__(self, fd: int, deadline: Deadline) -> None:
        self.fd = fd
        self.deadline = deadline

    def write(self, data: bytes) -> int:
        rest = memoryview(data)
        while rest:
            if not select.select([], [self.fd], [], self.deadline.remaining())[1]:
                raise Refused("acquisition deadline exceeded", code=Code.DEADLINE)
            try:
                written = os.write(self.fd, rest)
            except BlockingIOError:
                continue
            rest = rest[written:]
        return len(data)

    def flush(self) -> None:
        """Writes go directly to the pipe."""


@contextmanager
def output_pipe(fd: int, deadline: Deadline) -> Generator[Pipe, None, None]:
    blocking = os.get_blocking(fd)
    os.set_blocking(fd, False)
    try:
        yield Pipe(fd, deadline)
    finally:
        os.set_blocking(fd, blocking)
