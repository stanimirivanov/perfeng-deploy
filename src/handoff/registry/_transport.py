"""Authenticated GETs for the installed qualification package policy."""

import base64
import http.client
import re
import ssl
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from datetime import datetime, timezone
from email.message import Message
from typing import Protocol
from urllib.parse import urlencode, urlsplit

from ..canonical_json import parse_json
from ..errors import Code, Refused
from .._validation import require
from .._deadline import Deadline
from .._oci import ARGO, MANIFEST, REGISTRY, RELEASES, SHA256, TOKEN_URL, DELIVERY


class Response(Protocol):
    """The subset of an HTTP response consumed before leaving its context."""

    @property
    def status(self) -> int: ...
    @property
    def headers(self) -> Message: ...
    def read(self, size: int) -> bytes: ...


Get = Callable[[str, dict[str, str]], AbstractContextManager[Response]]


class BoundedResponse:
    """Check elapsed time between socket reads even if a peer trickles bytes."""

    def __init__(self, response: http.client.HTTPResponse, deadline: Deadline) -> None:
        self.response = response
        self.status = response.status
        self.headers = response.headers
        self.deadline = deadline

    def read(self, size: int) -> bytes:
        self.deadline.remaining()
        return self.response.read1(size)


def reference(value: object, package: str) -> str:
    """Validate the repository scope and return its immutable object digest."""
    prefix = f"{REGISTRY}/{package}@"
    if not isinstance(value, str) or not value.startswith(prefix):
        raise Refused("package refused", code=Code.REGISTRY)
    digest = value[len(prefix) :]
    require(SHA256.fullmatch(digest), "digest reference required")
    return digest


@contextmanager
def https_get(
    url: str, headers: dict[str, str], deadline: Deadline
) -> Iterator[Response]:
    # HTTPSConnection has no redirect, proxy, cookie, netrc or login handler.
    parts = urlsplit(url)
    # Explicit context avoids the default helper's SSLKEYLOGFILE side effect.
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_default_certs()
    connection = http.client.HTTPSConnection(
        parts.hostname or "", timeout=min(20, deadline.remaining()), context=tls
    )
    try:
        path = parts.path + ("?" + parts.query if parts.query else "")
        connection.request("GET", path, headers=headers)
        with connection.getresponse() as response:
            yield BoundedResponse(response, deadline)
    finally:
        connection.close()


def header(response: Response, name: str) -> str | None:
    """Return a singleton response header or refuse ambiguity."""
    values = response.headers.get_all(name, [])
    require(len(values) <= 1, "ambiguous response header")
    return values[0] if values else None


def challenge_ok(challenge: str | None, scope: str) -> None:
    # GHCR's quoted Bearer parameters. No fallback to a different auth scheme.
    scheme, _, params = (challenge or "").partition(" ")
    require(scheme.lower() == "bearer", "registry challenge refused")
    fields = {}
    for part in params.split(","):
        match = re.fullmatch(r'\s*(realm|service|scope)="([^"\\]*)"\s*', part)
        if not match or match[1] in fields:
            raise Refused("registry challenge refused", code=Code.REGISTRY)
        fields[match[1]] = match[2]
    require(
        fields.get("realm") == TOKEN_URL
        and fields.get("service") == REGISTRY
        and fields.get("scope", scope) == scope,
        "registry challenge refused",
    )


def delivery_url(value: str | None) -> str:
    # The signed path and query remain opaque. The origin is exact.
    require(
        value
        and re.fullmatch(
            rf"https://{re.escape(DELIVERY)}(?::443)?/[^\s\\#]*", value, re.ASCII
        )
        and all(32 < ord(c) < 127 for c in value),
        "blob delivery refused",
    )
    assert value is not None
    return value


class Registry:
    """Read only pinned objects, exchanging and caching tokens per package."""

    def __init__(
        self,
        actor: str | None,
        job_token: str | None,
        get: Get | None = None,
        clock: Callable[[], float] = time.monotonic,
        *,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        deadline: Deadline | None = None,
    ):
        require(actor and job_token and ":" not in actor, "job credential unavailable")
        self.basic = base64.b64encode(f"{actor}:{job_token}".encode()).decode()
        self.deadline = deadline or Deadline(clock)
        self.get = get or (lambda url, headers: https_get(url, headers, self.deadline))
        self.wall_clock = wall_clock
        self.clock = clock
        self.tokens: dict[str, tuple[str, float]] = {}

    def exchange(self, package: str, challenge: str | None) -> str:
        scope = f"repository:{package}:pull"
        challenge_ok(challenge, scope)
        query = urlencode({"service": REGISTRY, "scope": scope})
        started = self.clock()
        with self.get(
            TOKEN_URL + "?" + query, {"Authorization": "Basic " + self.basic}
        ) as r:
            require(r.status == 200, "token exchange refused")
            raw = bytearray()
            while len(raw) <= 65536:
                chunk = r.read(65537 - len(raw))
                if not chunk:
                    break
                raw.extend(chunk)
        require(len(raw) <= 65536, "token response too large")
        data = parse_json(bytes(raw))
        token = data.get("token", data.get("access_token"))
        require(
            isinstance(token, str)
            and re.fullmatch(r"[A-Za-z0-9._~+/=-]+", token)
            and data.get("access_token", token) == token,
            "invalid pull token",
        )
        ttl = data.get("expires_in", 60)
        require(type(ttl) is int and ttl > 0, "invalid token lifetime")
        # Shorten cache lifetime when the issuer dates the token in the past.
        if "issued_at" in data:
            try:
                issued = datetime.fromisoformat(
                    data["issued_at"].replace("Z", "+00:00")
                )
                require(issued.tzinfo is not None, "invalid token issue time")
                age = (self.wall_clock() - issued).total_seconds()
            except (TypeError, AttributeError, ValueError, OverflowError):
                raise Refused("invalid token issue time") from None
            ttl -= max(0, age)
            require(ttl > 0, "expired pull token")
        assert isinstance(token, str)
        self.tokens[package] = (token, started + min(ttl, 300))
        return token

    @contextmanager
    def fetch(self, package: str, kind: str, digest: str) -> Iterator[Response]:
        """Authenticate once and follow at most one credential-free blob redirect."""
        self.deadline.remaining()
        require(
            package in (RELEASES, ARGO)
            and kind in ("manifests", "blobs")
            and SHA256.fullmatch(digest),
            "registry request refused",
        )
        url = f"https://{REGISTRY}/v2/{package}/{kind}/{digest}"
        token, expiry = self.tokens.get(package, (None, 0))
        headers = {"Accept": MANIFEST} if kind == "manifests" else {}
        if token and self.clock() < expiry:
            headers["Authorization"] = "Bearer " + token
        with ExitStack() as stack:
            response = stack.enter_context(self.get(url, headers.copy()))
            if response.status == 401:
                challenge = header(response, "WWW-Authenticate")
                stack.close()
                headers["Authorization"] = "Bearer " + self.exchange(package, challenge)
                response = stack.enter_context(self.get(url, headers))
            if response.status == 307 and kind == "blobs":
                target = delivery_url(header(response, "Location"))
                stack.close()
                response = stack.enter_context(self.get(target, {}))
            require(response.status == 200, "registry read refused")
            require(
                header(response, "Content-Encoding") in (None, "identity"),
                "encoded response refused",
            )
            yield response
