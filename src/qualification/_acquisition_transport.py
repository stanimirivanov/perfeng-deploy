"""The two HTTP transports used by acquisition qualification."""

from contextlib import suppress
from http.client import HTTPResponse, HTTPSConnection, IncompleteRead
from typing import Protocol

MEDIA = "application/vnd.oci.image.manifest.v1+json"
INDEX = "application/vnd.oci.image.index.v1+json"
MAX_ACTIONS_RESPONSE = 262144

type RegistryReply = tuple[int, str, bytes]


class RegistryRequest(Protocol):
    """Send an authenticated registry request, optionally reading a bounded body."""

    def __call__(
        self,
        method: str,
        path: str,
        auth: str,
        body: bytes | None = None,
        *,
        read_limit: int = 0,
    ) -> RegistryReply:
        """Return the response status, normalized media type and requested bytes."""
        ...


class Refused(ValueError):
    """Report a fixed diagnosis to the operator."""


def _read_success_body(response: HTTPResponse, limit: int) -> bytes:
    if not limit or response.status != 200:
        return b""
    data = response.read(limit + 1)
    if response.length and len(data) <= limit:
        raise IncompleteRead(b"")
    return data


def registry_request(
    method: str, path: str, auth: str, body: bytes | None = None, *, read_limit: int = 0
) -> RegistryReply:
    """Use the fixed GHCR endpoint for the read or disposable write."""
    connection = HTTPSConnection("ghcr.io", timeout=15)
    try:
        headers = {"Authorization": auth, "Accept": MEDIA}
        if read_limit and path.startswith("/v2/"):
            # Ask for an index so the fixture check can refuse it explicitly.
            headers["Accept"] = f"{MEDIA}, {INDEX}"
        if body is not None:
            headers["Content-Type"] = MEDIA
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = _read_success_body(response, read_limit)
        media = response.getheader("Content-Type", "").partition(";")[0].strip().lower()
        return response.status, media, data
    finally:
        with suppress(OSError):
            connection.close()


def github_get(path: str) -> tuple[int, bytes]:
    """Read public GitHub Actions metadata over the fixed endpoint."""
    # Public Actions metadata needs no credential. Never forward the registry token.
    connection = HTTPSConnection("api.github.com", timeout=6)
    try:
        connection.request(
            "GET",
            path,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "perfeng-acquisition-qualification",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        response = connection.getresponse()
        data = _read_success_body(response, MAX_ACTIONS_RESPONSE)
        return response.status, data
    finally:
        with suppress(OSError):
            connection.close()
