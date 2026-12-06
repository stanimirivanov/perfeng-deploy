"""Pinned OCI protocol identifiers and installed qualification package scopes."""

import re
from ._qualification import ARGO as ARGO, RELEASES as RELEASES

REGISTRY = "ghcr.io"
TOKEN_URL = "https://ghcr.io/token"
DELIVERY = "pkg-containers.githubusercontent.com"
SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
EMPTY = "application/vnd.oci.empty.v1+json"
CONFIG = "application/vnd.perfeng.release.config.v2+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"
