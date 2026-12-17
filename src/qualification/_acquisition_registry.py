"""Check the enrolled OCI manifest fixtures through the restricted identity."""

from collections.abc import Callable
import hashlib
from http.client import HTTPException, IncompleteRead
import json
import re
from socket import EAI_AGAIN, gaierror
import time
from typing import Literal
from urllib.parse import urlencode

from ._acquisition_transport import (
    INDEX,
    MEDIA,
    Refused,
    RegistryReply,
    RegistryRequest,
)

A = "stanimirivanov/registry-qualification-a/releases"
TAG = "fixture-48057734721-1-x"
ORIGINAL = "sha256:5f0745c660336fd6e6cfafbaae9f52610aada32771814e9b84c443658c56c27c"
MAX_TOKEN_RESPONSE = 65536
MAX_MANIFEST_RESPONSE = 65536
TRANSIENT_READ_STATUS = {408, 429, 500, 502, 503, 504}
READ_ATTEMPTS = 3


def _read(
    send: RegistryRequest, path: str, auth: str, *, limit: int = 0
) -> RegistryReply:
    attempt = 0
    while True:
        last = attempt == READ_ATTEMPTS - 1
        try:
            reply = send("GET", path, auth, read_limit=limit)
        except (ConnectionError, IncompleteRead, TimeoutError, gaierror) as error:
            if isinstance(error, gaierror) and error.errno != EAI_AGAIN:
                raise Refused("registry read unavailable") from None
            if last:
                raise Refused("registry read unavailable after retries") from None
        except (HTTPException, OSError):
            raise Refused("registry read unavailable") from None
        else:
            if last or reply[0] not in TRANSIENT_READ_STATUS:
                return reply
        time.sleep(0.25 * 2**attempt)
        attempt += 1


def _exchange(
    send: RegistryRequest, basic: str, package: str, actions: str
) -> tuple[int, str | None]:
    query = urlencode(
        {"service": "ghcr.io", "scope": f"repository:{package}:{actions}"}
    )
    status, _, data = _read(send, "/token?" + query, basic, limit=MAX_TOKEN_RESPONSE)
    if status != 200:
        return status, None
    if len(data) > MAX_TOKEN_RESPONSE:
        raise Refused("registry token response exceeds limit")
    try:
        response = json.loads(data)
    except (RecursionError, ValueError):
        raise Refused("invalid registry token response") from None
    token = response.get("token") if isinstance(response, dict) else None
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token):
        raise Refused("invalid registry token response")
    return status, "Bearer " + token


def _manifest(package: str, ref: str) -> str:
    return f"/v2/{package}/manifests/{ref}"


def _verify_manifest_profile(media: str, data: bytes) -> None:
    if media == INDEX:
        raise Refused("original fixture is an OCI index")
    if len(data) > MAX_MANIFEST_RESPONSE:
        raise Refused(
            f"original fixture manifest exceeds {MAX_MANIFEST_RESPONSE} bytes"
        )
    try:
        document = json.loads(data)
    except (RecursionError, ValueError):
        raise Refused("unsupported original fixture manifest") from None
    if not isinstance(document, dict):
        raise Refused("unsupported original fixture manifest")
    if document.get("mediaType") == INDEX:
        raise Refused("original fixture is an OCI index")
    if (
        media != MEDIA
        or document.get("mediaType", MEDIA) != MEDIA
        or document.get("schemaVersion") != 2
    ):
        raise Refused("unsupported original fixture manifest")


def _verify_original_fixture(send: RegistryRequest, basic: str) -> tuple[str, bytes]:
    status, auth = _exchange(send, basic, A, "pull")
    if auth is None:
        raise Refused(f"original fixture token exchange returned HTTP {status}")
    for label, ref in (("tag", TAG), ("digest", ORIGINAL)):
        status, media, data = _read(
            send, _manifest(A, ref), auth, limit=MAX_MANIFEST_RESPONSE
        )
        if status != 200:
            raise Refused(f"original fixture {label} returned HTTP {status}")
        _verify_manifest_profile(media, data)
        if "sha256:" + hashlib.sha256(data).hexdigest() != ORIGINAL:
            raise Refused(f"original fixture {label} digest mismatch")
    return auth, data


def _require_absent(send: RegistryRequest, auth: str, disposable: str) -> None:
    status, _, _ = _read(send, _manifest(A, disposable), auth)
    if status == 200:
        raise Refused("Attempted tag is present")
    if status != 404:
        raise Refused(f"Attempted tag read returned HTTP {status}")


def check_tenant_b(
    send: RegistryRequest,
    basic: str,
    package: str,
    digest: str,
    note: Callable[[str], None],
) -> bool:
    """Verify whether the restricted identity can read one enrolled object."""
    label = "tenant B " + package.rsplit("/", 1)[-1]
    try:
        status, auth = _exchange(send, basic, package, "pull")
        operation = "token exchange"
        if auth is not None:
            status, _, _ = _read(send, _manifest(package, digest), auth)
            operation = "manifest GET"
    except Refused as refusal:
        note(f"{label}: inconclusive. {refusal}")
        return False
    if status == 403:
        note(f"{label}: {operation} denied (HTTP 403)")
        return True
    if status == 404 and operation == "manifest GET":
        note(f"{label}: manifest GET masked (HTTP 404)")
        return True
    note(f"{label}: {operation} returned HTTP {status}. Isolation unverified")
    return False


type WriteOutcome = Literal["inconclusive", "denied", "unexpected-write"]


def write_probe(
    send: RegistryRequest, basic: str, disposable: str, data: bytes
) -> tuple[WriteOutcome, str]:
    """Attempt a single disposable manifest PUT and classify its response."""
    try:
        status, auth = _exchange(send, basic, A, "pull,push")
    except Refused as refusal:
        return "inconclusive", f"push token exchange: {refusal}"
    if status == 403:
        return "denied", "push token exchange returned HTTP 403"
    if auth is None:
        return "inconclusive", f"push token exchange returned HTTP {status}"
    try:
        status, _, _ = send("PUT", _manifest(A, disposable), auth, data)
    except (HTTPException, OSError):
        return "inconclusive", "manifest PUT response unavailable"
    detail = f"manifest PUT returned HTTP {status}"
    if status == 403:
        return "denied", detail
    if 200 <= status < 300:
        return "unexpected-write", detail
    return "inconclusive", detail


def verify_probe_state(send: RegistryRequest, basic: str, disposable: str) -> bytes:
    """Verify the original bytes and the absence of the run's disposable tag."""
    auth, data = _verify_original_fixture(send, basic)
    _require_absent(send, auth, disposable)
    return data
