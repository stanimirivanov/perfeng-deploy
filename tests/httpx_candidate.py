"""Qualification-only HTTPX adapter behind the existing Registry GET seam."""

import asyncio
import ssl
from contextlib import contextmanager
from email.message import Message
from urllib.parse import urlsplit

import httpx

from handoff.errors import Code, Refused


class BoundedResponse:
    def __init__(self, response, run):
        self.status = response.status_code
        self.headers = Message()
        for name, value in response.headers.raw:
            self.headers[name.decode("ascii")] = value.decode("latin1")
        self.body = response.aiter_raw()
        self.run = run
        self.pending = b""

    def read(self, size):
        if not self.pending:
            self.pending = self.run(lambda: anext(self.body, b""))
        data, self.pending = self.pending[:size], self.pending[size:]
        return data


@contextmanager
def candidate_get(url, headers, deadline):
    """Use HTTPX's public transport API with no client cookie or redirect state."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_default_certs()
    transport = httpx.AsyncHTTPTransport(verify=tls, trust_env=False)
    parts = urlsplit(url)
    target = parts.path + ("?" + parts.query if parts.query else "")
    request = httpx.Request(
        "GET",
        url,
        headers=headers,
        extensions={
            "target": target.encode("ascii"),
            "timeout": {"connect": 20, "read": 20, "write": 20, "pool": 20},
        },
    )

    async def bounded(operation):
        async with asyncio.timeout(deadline.remaining()):
            return await operation()

    with asyncio.Runner() as runner:

        def run(operation):
            try:
                return runner.run(bounded(operation))
            except TimeoutError as exc:
                raise Refused(
                    "acquisition deadline exceeded", code=Code.DEADLINE
                ) from exc
            except httpx.TransportError as exc:
                deadline.remaining()
                raise OSError("HTTPS operation failed") from exc

        try:
            response = run(lambda: transport.handle_async_request(request))
            try:
                yield BoundedResponse(response, run)
                deadline.remaining()
            finally:
                runner.run(response.aclose())
        finally:
            runner.run(transport.aclose())
