"""Authenticated GETs for the installed qualification package policy."""

import base64
from hashlib import sha256
import http.client
from dataclasses import dataclass
import re
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from datetime import datetime, UTC
from urllib.parse import urlencode

from handoff.canonical_json import parse_json
from handoff.errors import Code, Refused
from handoff._validation import require
from handoff._oci import installed_packages
from handoff._oci import header
from handoff._deadline import Deadline
from handoff._oci import MANIFEST, REGISTRY, SHA256, TOKEN_URL, DELIVERY


from ._https import Get, Response, https_get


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
    if not value:
        raise Refused("blob delivery refused", code=Code.REGISTRY)
    require(
        re.fullmatch(
            rf"https://{re.escape(DELIVERY)}(?::443)?/[^\s\\#]*", value, re.ASCII
        )
        and all(32 < ord(c) < 127 for c in value),
        "blob delivery refused",
    )
    return value


@dataclass(frozen=True, slots=True)
class Packages:
    releases: str
    argo: str

    @classmethod
    def installed(cls) -> "Packages":
        return cls(*installed_packages())


class Registry:
    """Read only pinned objects, exchanging and caching tokens per package."""

    public_checkout = False

    def __init__(
        self,
        actor: str | None,
        job_token: str | None,
        get: Get | None = None,
        clock: Callable[[], float] = time.monotonic,
        *,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if self.public_checkout:
            require(
                actor is None and job_token is None,
                "anonymous reader refuses credentials",
            )
            self.basic: str | None = None
            self.packages = Packages(*installed_packages(public=True))
        else:
            require(
                actor and job_token and ":" not in actor, "job credential unavailable"
            )
            self.basic = base64.b64encode(f"{actor}:{job_token}".encode()).decode()
            self.packages = Packages.installed()
        self.locations = {p: p for p in (self.packages.releases, self.packages.argo)}
        self.deadline = Deadline(clock)
        self.get = get or (lambda url, headers: https_get(url, headers, self.deadline))
        self.wall_clock = wall_clock
        self.clock = clock
        self.tokens: dict[str, tuple[str, float]] = {}

    @staticmethod
    def verify_control_plane(
        image: str, actor: str, credential: str, get: Get | None = None
    ) -> None:
        """Authenticate a fresh pull of only the release-selected Control Plane manifest."""
        package = "stanimirivanov/perfeng-control-plane"
        prefix, _, digest = image.partition("@")
        require(
            prefix == f"{REGISTRY}/{package}" and SHA256.fullmatch(digest),
            "Deploy: verify the pinned Control Plane image",
        )
        try:
            client = Registry(actor, credential, get)
            client._image_manifest(package, digest)
        except (OSError, http.client.HTTPException, Refused) as exc:
            raise Refused(
                "Infrastructure: check GHCR availability, enrolled package Read and selected manifest digest before reservation",
                code=Code.REGISTRY,
            ) from exc

    def _image_manifest(self, package: str, digest: str) -> None:
        url = f"https://{REGISTRY}/v2/{package}/manifests/{digest}"
        headers = {
            "Accept": ", ".join(
                (
                    MANIFEST,
                    "application/vnd.oci.image.index.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json",
                )
            )
        }
        with self.get(url, headers.copy()) as initial:
            require(initial.status == 401, "expected private image challenge")
            challenge = header(initial, "WWW-Authenticate")
        headers["Authorization"] = "Bearer " + self._exchange(package, challenge)
        with self.get(url, headers) as response:
            validate_response(response)
            limit = 4 * 1024 * 1024
            raw = bytearray()
            while len(raw) <= limit:
                part = response.read(min(65536, limit + 1 - len(raw)))
                if not part:
                    break
                raw.extend(part)
            require(
                len(raw) <= limit
                and "sha256:" + sha256(raw).hexdigest() == digest
                and header(response, "Docker-Content-Digest") in (None, digest)
                and parse_json(bytes(raw)).get("schemaVersion") == 2,
                "unexpected image manifest",
            )

    @staticmethod
    def anonymous_checkout(get: Get | None = None) -> "Registry":
        """Read only the reviewed public pair without an account credential."""
        return _AnonymousCheckout(None, None, get)

    @classmethod
    def for_staging(
        cls, actor: str | None, job_token: str | None, get: Get | None = None
    ) -> "Registry":
        """Read a publisher's staged copy using its final, retained logical names."""
        registry = cls(actor, job_token, get)
        registry.locations = dict(
            zip(registry.locations, installed_packages(staged=True), strict=True)
        )
        return registry

    def _exchange(self, package: str, challenge: str | None) -> str:
        scope = f"repository:{package}:pull"
        challenge_ok(challenge, scope)
        query = urlencode({"service": REGISTRY, "scope": scope})
        started = self.clock()
        headers = {"Authorization": "Basic " + self.basic} if self.basic else {}
        with self.get(TOKEN_URL + "?" + query, headers) as r:
            validate_response(r, "token exchange refused")
            raw = bytearray()
            while len(raw) <= 65536:
                chunk = r.read(65537 - len(raw))
                if not chunk:
                    break
                raw.extend(chunk)
        require(len(raw) <= 65536, "token response too large")
        data = parse_json(bytes(raw))
        token = data.get("token", data.get("access_token"))
        if (
            not isinstance(token, str)
            or not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", token)
            or data.get("access_token", token) != token
        ):
            raise Refused("invalid pull token", code=Code.REGISTRY)
        ttl = data.get("expires_in", 60)
        require(type(ttl) is int and ttl > 0, "invalid token lifetime")
        # Shorten cache lifetime when the issuer dates the token in the past.
        if "issued_at" in data:
            try:
                issued = datetime.fromisoformat(
                    data["issued_at"].replace("Z", "+00:00")
                )
                age = (self.wall_clock() - issued).total_seconds()
            except (TypeError, AttributeError, ValueError, OverflowError):
                raise Refused("invalid token issue time", code=Code.REGISTRY) from None
            require(issued.tzinfo is not None, "invalid token issue time")
            ttl -= max(0, age)
            require(ttl > 0, "expired pull token")
        self.tokens[package] = (token, started + min(ttl, 300))
        return token

    @contextmanager
    def fetch(
        self, package: str, kind: str, digest: str
    ) -> Generator[Response, None, None]:
        """Authenticate once and follow at most one credential-free blob redirect.

        Args:
            package: An explicitly allowed release or Argo repository.
            kind: The manifests or blobs endpoint.
            digest: A SHA-256 content address.
        Yields:
            A bounded response valid inside the context manager.
        Raises:
            Refused: Authorization, scope, response or deadline validation failed.
        """
        self.deadline.remaining()
        require(
            package in (self.packages.releases, self.packages.argo)
            and kind in ("manifests", "blobs")
            and SHA256.fullmatch(digest),
            "registry request refused",
        )
        package = self.locations[package]
        url = f"https://{REGISTRY}/v2/{package}/{kind}/{digest}"
        token, expiry = self.tokens.get(package, (None, 0))
        headers = {"Accept": MANIFEST} if kind == "manifests" else {}
        if token and self.clock() < expiry:
            headers["Authorization"] = "Bearer " + token
        with self._authenticated(url, headers, package) as response:
            if response.status != 307 or kind != "blobs":
                validate_response(response)
                yield response
                return
            target = delivery_url(header(response, "Location"))
        with self.get(target, {}) as delivery:
            validate_response(delivery)
            yield delivery

    @contextmanager
    def _authenticated(
        self, url: str, headers: dict[str, str], package: str
    ) -> Generator[Response, None, None]:
        with self.get(url, headers.copy()) as initial:
            if initial.status != 401:
                yield initial
                return
            challenge = header(initial, "WWW-Authenticate")
        headers["Authorization"] = "Bearer " + self._exchange(package, challenge)
        with self.get(url, headers) as replay:
            yield replay


class _AnonymousCheckout(Registry):
    public_checkout = True


def validate_response(
    response: Response, refusal: str = "registry read refused"
) -> None:
    require(response.status == 200, refusal)
    require(
        header(response, "Content-Encoding") in (None, "identity"),
        "encoded response refused",
    )
    length = header(response, "Content-Length")
    transfer = header(response, "Transfer-Encoding")
    if length is not None:
        require(
            length.isascii()
            and length.isdecimal()
            and len(length) <= 16
            and transfer is None,
            "invalid response length",
        )
    if transfer is not None:
        require(transfer.lower() == "chunked", "unsupported transfer encoding")
