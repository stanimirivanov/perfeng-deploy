"""Approved synthetic scope for the recording API."""

import pytest
from qualification.e3.recovery import Attempt


@pytest.fixture
def attempt():
    return Attempt("cluster", "lease", "epoch", "release", "approval", "initial")


@pytest.fixture
def keys():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return {role: Ed25519PrivateKey.generate() for role in ("owner", "operations")}


@pytest.fixture
def trust(keys):
    return {role: key.public_key().public_bytes_raw() for role, key in keys.items()}


@pytest.fixture
def sign(keys):
    def issue(lease, scope, action, detail="", role="operations", **evidence):
        return keys[role].sign(lease.decision(scope, action, detail, **evidence))

    return issue
