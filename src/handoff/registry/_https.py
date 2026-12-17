"""Read-only HTTPS operations bounded by one acquisition deadline."""

import socket
import threading
from concurrent.futures import Future
from contextlib import suppress
import http.client
import ssl
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager
from email.message import Message
from typing import Protocol
from urllib.parse import urlsplit

from handoff.errors import Code, Refused
from handoff._deadline import Deadline


class Response(Protocol):
    """The subset of an HTTP response consumed before leaving its context."""

    @property
    def status(self) -> int: ...
    @property
    def headers(self) -> Message: ...
    def read(self, size: int) -> bytes: ...


Get = Callable[[str, dict[str, str]], AbstractContextManager[Response]]


class BoundedResponse:
    """Apply the remaining acquisition budget to each individual socket read."""

    def __init__(
        self,
        response: http.client.HTTPResponse,
        sock: ssl.SSLSocket,
        deadline: Deadline,
    ) -> None:
        self.response = response
        self.sock = sock
        self.status = response.status
        self.headers = response.headers
        self.deadline = deadline

    def read(self, size: int) -> bytes:
        remaining = self.deadline.remaining()
        if self.response.isclosed():
            return b""
        self.sock.settimeout(min(20, remaining))
        try:
            return self.response.read1(size)
        finally:
            # The deadline timer interrupts TLS I/O, which can return EOF or an OS error.
            self.deadline.remaining()


class PendingGet:
    """Own a connection while DNS, TLS and response-header parsing can block."""

    def __init__(
        self, connection: http.client.HTTPSConnection, deadline: Deadline
    ) -> None:
        self.connection = connection
        self.deadline = deadline
        self.cancelled = threading.Event()
        self.sock: ssl.SSLSocket | None = None

    def open(self, path: str, headers: dict[str, str]) -> BoundedResponse:
        try:
            self.connection.connect()
            sock = self.connection.sock
            if not isinstance(sock, ssl.SSLSocket):
                raise Refused("TLS connection unavailable", code=Code.REGISTRY)
            self.sock = sock
            # A resolver can finish after the caller has already timed out.
            if self.cancelled.is_set():
                raise Refused("acquisition deadline exceeded", code=Code.DEADLINE)
            sock.settimeout(min(20, self.deadline.remaining()))
            self.connection.auto_open = 0
            self.connection.request("GET", path, headers=headers)
            response = self.connection.getresponse()
            return BoundedResponse(response, sock, self.deadline)
        finally:
            if self.cancelled.is_set():
                self.connection.close()

    def open_response(
        self, path: str, headers: dict[str, str], future: Future[BoundedResponse]
    ) -> None:
        try:
            stream = self.open(path, headers)
        except BaseException as exc:  # noqa: BLE001 -- relay worker failure to the calling thread
            future.set_exception(exc)
        else:
            future.set_result(stream)

    def cancel(self) -> None:
        self.cancelled.set()
        if self.sock is not None:
            with suppress(OSError):
                self.sock.shutdown(socket.SHUT_RDWR)


@contextmanager
def https_get(
    url: str, headers: dict[str, str], deadline: Deadline
) -> Generator[Response, None, None]:
    parts = urlsplit(url)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_default_certs()
    connection = http.client.HTTPSConnection(
        parts.hostname or "", timeout=min(20, deadline.remaining()), context=tls
    )
    pending = PendingGet(connection, deadline)
    path = parts.path + ("?" + parts.query if parts.query else "")
    future: Future[BoundedResponse] = Future()
    worker = threading.Thread(
        target=pending.open_response, args=(path, headers, future), daemon=True
    )
    worker.start()
    try:
        try:
            stream = future.result(timeout=deadline.remaining())
        except TimeoutError as exc:
            raise Refused("acquisition deadline exceeded", code=Code.DEADLINE) from exc
        # A chunked HTTP read can itself parse trailers with multiple socket
        # operations. Interrupt the actual socket at the absolute deadline.
        timer = threading.Timer(deadline.remaining(), pending.cancel)
        timer.daemon = True
        timer.start()
        try:
            yield stream
            deadline.remaining()
        finally:
            timer.cancel()
    finally:
        pending.cancel()
        future.add_done_callback(close_response)
        connection.close()


def close_response(future: Future[BoundedResponse]) -> None:
    if future.exception() is None:
        future.result().response.close()
