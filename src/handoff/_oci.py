"""Pinned OCI protocol identifiers and installed qualification package scopes."""

import re
from importlib import resources
from .canonical_json import parse_json
from ._validation import require
from .errors import Code, Refused
from typing import Protocol
from email.message import Message


class Headers(Protocol):
    @property
    def headers(self) -> Message: ...


REGISTRY = "ghcr.io"
TOKEN_URL = "https://ghcr.io/token"  # noqa: S105 -- pinned HTTPS endpoint
DELIVERY = "pkg-containers.githubusercontent.com"
SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
EMPTY = "application/vnd.oci.empty.v1+json"
CONFIG = "application/vnd.perfeng.release.config.v2+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"


def reference(value: object, package: str) -> str:
    """Validate the repository scope and return its immutable object digest."""
    prefix = f"{REGISTRY}/{package}@"
    if not isinstance(value, str) or not value.startswith(prefix):
        raise Refused("package refused", code=Code.REGISTRY)
    digest = value[len(prefix) :]
    require(SHA256.fullmatch(digest), "digest reference required")
    return digest


def header(response: Headers, name: str) -> str | None:
    """Return a singleton response header or refuse ambiguity."""
    values = response.headers.get_all(name, [])
    require(len(values) <= 1, "ambiguous response header")
    return values[0] if values else None


def installed_packages(
    *, staged: bool = False, public: bool = False
) -> tuple[str, str]:
    """Return the enrolled qualification package paths in release, Argo order."""
    name = "staging.json" if staged else "packages.json"
    if public:
        name = "checkout-packages.json"
    policy = parse_json(resources.files("handoff.registry").joinpath(name).read_bytes())
    return policy["releases"], policy["argo"]
