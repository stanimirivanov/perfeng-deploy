"""Read-only GHCR transport for the qualification packages."""

import base64
import json
import math
import re
import ssl
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from http.client import HTTPSConnection
from urllib.parse import urlencode, urlsplit

REGISTRY = "ghcr.io"
TOKEN_URL = "https://ghcr.io/token"
DELIVERY = "pkg-containers.githubusercontent.com"
RELEASES = "stanimirivanov/registry-qualification-a/releases"
ARGO = "stanimirivanov/registry-qualification-a/argo"
SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


class Refused(ValueError):
    """Only fixed, non-sensitive failure categories may cross the CLI boundary."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def parse_json(raw):
    def finite_float(text):
        value = float(text)
        require(math.isfinite(value), "non-finite JSON number")
        return value

    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique,
            parse_float=finite_float,
            parse_constant=finite_float,
        )
    except Refused:
        raise
    except (RecursionError, ValueError):
        raise Refused("invalid JSON metadata") from None
    require(isinstance(value, dict), "expected metadata object")
    return value


def reference(value, package):
    prefix = f"{REGISTRY}/{package}@"
    require(isinstance(value, str) and value.startswith(prefix), "package refused")
    digest = value[len(prefix) :]
    require(SHA256.fullmatch(digest), "digest reference required")
    return digest


@contextmanager
def https_get(url, headers):
    # HTTPSConnection has no redirect, proxy, cookie, netrc or login handler.
    parts = urlsplit(url)
    # Explicit context avoids the default helper's SSLKEYLOGFILE side effect.
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_default_certs()
    connection = HTTPSConnection(parts.hostname, timeout=20, context=tls)
    try:
        path = parts.path + ("?" + parts.query if parts.query else "")
        connection.request("GET", path, headers=headers)
        with connection.getresponse() as response:
            yield response
    finally:
        connection.close()


def header(response, name):
    values = response.headers.get_all(name, [])
    require(len(values) <= 1, "ambiguous response header")
    return values[0] if values else None


def challenge_ok(challenge, scope):
    # GHCR's quoted Bearer parameters. No fallback to a different auth scheme.
    scheme, _, params = (challenge or "").partition(" ")
    require(scheme.lower() == "bearer", "registry challenge refused")
    fields = {}
    for part in params.split(","):
        match = re.fullmatch(r'\s*(realm|service|scope)="([^"\\]*)"\s*', part)
        require(match and match[1] not in fields, "registry challenge refused")
        fields[match[1]] = match[2]
    require(
        fields.get("realm") == TOKEN_URL
        and fields.get("service") == REGISTRY
        and fields.get("scope", scope) == scope,
        "registry challenge refused",
    )


def delivery_url(value):
    # The signed path and query remain opaque. The origin is exact.
    require(
        value
        and re.fullmatch(
            rf"https://{re.escape(DELIVERY)}(?::443)?/[^\s\\#]*", value, re.ASCII
        )
        and all(32 < ord(c) < 127 for c in value),
        "blob delivery refused",
    )
    return value


class Registry:
    def __init__(self, actor, job_token, get=https_get, clock=time.monotonic):
        require(actor and job_token and ":" not in actor, "job credential unavailable")
        self.basic = base64.b64encode(f"{actor}:{job_token}".encode()).decode()
        self.get = get
        self.clock = clock
        self.tokens = {}

    def exchange(self, package, challenge):
        scope = f"repository:{package}:pull"
        challenge_ok(challenge, scope)
        query = urlencode({"service": REGISTRY, "scope": scope})
        started = self.clock()
        with self.get(
            TOKEN_URL + "?" + query, {"Authorization": "Basic " + self.basic}
        ) as r:
            require(r.status == 200, "token exchange refused")
            raw = r.read(65537)
        require(len(raw) <= 65536, "token response too large")
        data = parse_json(raw)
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
                age = (datetime.now(timezone.utc) - issued).total_seconds()
            except (TypeError, AttributeError, ValueError, OverflowError):
                raise Refused("invalid token issue time") from None
            ttl -= max(0, age)
            require(ttl > 0, "expired pull token")
        self.tokens[package] = (token, started + min(ttl, 300))
        return token

    @contextmanager
    def fetch(self, package, kind, digest):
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
