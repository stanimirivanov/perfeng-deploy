"""Publish without replacement and dispatch only from the winning invocation."""

from collections.abc import Callable, Generator
from contextlib import contextmanager
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from ._api import RecordingAPI
from ._records import Attempt, Lease, digest, require


class Writer:
    """A fresh instance can recover using only the independently registered API."""

    def __init__(
        self,
        api: RecordingAPI,
        directory: Path,
        fault: Callable[[str], None] = lambda _: None,
    ):
        self.api = api
        self.directory = directory
        self.fault = fault

    @contextmanager
    def _boundary(self, step: str) -> Generator[None, None, None]:
        self.fault("before:" + step)
        yield
        self.fault("after:" + step)

    def _persist(self, raw: bytes, phase: str) -> None:
        self.directory.mkdir(mode=0o700, exist_ok=True)
        path = self.directory / digest(raw)
        with NamedTemporaryFile(dir=self.directory) as f:
            require(f.write(raw) == len(raw))
            f.flush()
            with self._boundary(phase + ":file"):
                os.fsync(f.fileno())
            with self._boundary(phase + ":publish"):
                try:
                    os.link(f.name, path)
                except FileExistsError:
                    require(not path.is_symlink() and path.read_bytes() == raw)
        fd = os.open(self.directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            with self._boundary(phase + ":directory"):
                os.fsync(fd)
        finally:
            os.close(fd)
        require(path.read_bytes() == raw)

    def _commit(
        self, scope: Attempt, lease: Lease, phase: str, result: str = ""
    ) -> Lease:
        raw = lease.record(scope, phase, result)
        self._persist(raw, phase)
        with self._boundary(phase + ":api"):
            self.api.publish(scope, raw)
        with self._boundary(phase + ":readback"):
            require(self.api.read(digest(raw)) == raw)
        with self._boundary(phase + ":cas"):
            updated = self.api.advance(scope, lease, result)
        require(updated.head == digest(raw) and self.api.snapshot(scope) == updated)
        return updated

    def run(self, scope: Attempt) -> str:
        """Send once or recover by observation. Inconclusive evidence never retries."""
        lease = self.api.snapshot(scope)
        if lease.phase == "confirmed":
            require(self.api.observe(scope) == lease.result)
            return lease.result
        if lease.phase == "idle":
            lease = self._commit(scope, lease, "intent")
            with self._boundary("send"):
                self.api.send(scope, lease, scope.request())
        require(lease.phase == "intent")
        observed = self.api.observe(scope)
        require(bool(observed))
        return self._commit(scope, lease, "confirmed", observed).result
