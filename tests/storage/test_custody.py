"""Prove the SOPS fixture needs independent Storage authority before decryption."""

from dataclasses import replace
from hashlib import sha256
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jwt
import pytest

from storage.delivery import Package, Sops
from storage.custody import Selection, authorize, require_compatible, verify

CIPHER = b"synthetic ciphertext"
SCOPE = Selection("v2", "synthetic", "sha256:" + "a" * 64, ("age1a", "age1b"))


@pytest.mark.parametrize(
    "change",
    ["target", "descriptor", "version", "recipients", "key", "ciphertext", "expired"],
)
def test_substitution_refused_before_decryption(change):
    signer = Ed25519PrivateKey.generate()
    token = authorize(
        signer, SCOPE, CIPHER, expires=1 if change == "expired" else 4102444800
    )
    expected = SCOPE
    if change in {"target", "descriptor", "version"}:
        expected = replace(SCOPE, **{change: "different"})
    if change == "recipients":
        expected = replace(SCOPE, recipients=("age1a", "age1c"))
    if change == "key":
        signer = Ed25519PrivateKey.generate()
    with pytest.raises((ValueError, jwt.InvalidTokenError)):
        verify(
            signer.public_key(),
            token,
            expected,
            CIPHER + b"x" if change == "ciphertext" else CIPHER,
        )


def test_ciphertext_authority_does_not_disclose_the_package():
    signer = Ed25519PrivateKey.generate()
    token = authorize(signer, SCOPE, CIPHER, expires=4102444800)
    verify(signer.public_key(), token, SCOPE, CIPHER)
    claims = jwt.decode(
        token, signer.public_key(), algorithms=["EdDSA"], audience="synthetic"
    )
    assert claims["sub"] == sha256(CIPHER).hexdigest()
    assert "body" not in claims


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("PERFENG_TEST_SOPS"), reason="requires pinned SOPS"
)
def test_recovery_rejects_reencrypted_package(tmp_path):
    for directory in ("source", "backup"):
        (tmp_path / directory).mkdir()
    source = Sops(tmp_path)
    package = Package("v2", "synthetic", b"disposable-replacement", SCOPE.descriptor)
    source.publish(replace(package, version="v1", body=b"disposable-original"))
    source.publish(package)
    source.deny()
    assert source.fetch("v2", "successor") == package
    (tmp_path / "operator").unlink()
    (tmp_path / "source/v2").unlink()
    del source.signer
    (tmp_path / "successor").unlink()
    assert source.restore() == package
    substitute = source.encrypt(
        "other", package.serialize(), ",".join(source.selections["v2"].recipients)
    )
    (tmp_path / "backup/v2").write_bytes(substitute)
    with pytest.raises(ValueError):
        source.restore()


def test_rollback_requires_the_same_storage_consumers():
    rows = [
        dict(
            name="server",
            namespace="ns",
            kind="Secret",
            keys=["s3.json"],
            stage="foundations",
            role="Storage and Operations",
        )
    ]
    require_compatible(rows, rows)
    for older in (
        [],
        [{**rows[0], "keys": ["other"]}],
        [{**rows[0], "namespace": "other"}],
    ):
        with pytest.raises(ValueError):
            require_compatible(rows, older)
