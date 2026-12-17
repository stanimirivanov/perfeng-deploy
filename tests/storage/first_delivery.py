"""Issue a synthetic Storage package independently of the qualification reader."""

import hashlib
import json
from pathlib import Path
import subprocess
from unittest.mock import Mock
from time import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from storage.custody import Selection, authorize
from storage.delivery import Package, SOPS, Sops


def seal(root, enrollment, package, *, change="", monkeypatch=None):
    scope = package["scope"]
    value = Package(
        package["packageVersion"],
        scope["targetUid"],
        package["files"][scope["secretKey"]].encode(),
        scope["descriptor"],
    )
    raw = value.serialize()
    if change == "inner":
        raw = json.dumps({**json.loads(raw), "target": "other"}).encode()
    if monkeypatch is None:
        source = root / "custody"
        (source / "source").mkdir(parents=True)
        sops = Sops(source)
        signer = sops.signer
        recipients = sorted([sops.operator, sops.recovery])
        sealed = sops.encrypt("package", raw, ",".join(recipients))
        for name in ("operator", "recovery"):
            (source / name).rename(enrollment / (name + ".age"))
    else:
        signer = Ed25519PrivateKey.generate()
        recipients = ["age1a", "age1b"]
        sealed = json.dumps(
            {
                "body": "ENC[fixture]",
                "sops": {"age": [{"recipient": r} for r in recipients]},
            }
        ).encode()
        fake_sops(monkeypatch, change, sealed, raw)
    if change == "recipients":
        recipients = ["age1a", "age1c"]
    selection = Selection(
        value.version, value.target, value.descriptor, tuple(recipients)
    )
    (enrollment / "storage.json").write_text(
        json.dumps(
            {
                "publicKey": signer.public_key().public_bytes_raw().hex(),
                "recipients": recipients,
            }
        )
    )
    token = authorize(
        Ed25519PrivateKey.generate() if change == "signature" else signer,
        selection,
        sealed,
        expires=1 if change == "expired" else int(time()) + 3600,
    )
    path = root / "package"
    path.write_bytes(sealed + (b" " if change == "ciphertext" else b""))
    (root / "package.jwt").write_text(token)
    return path


def fake_sops(monkeypatch, change, sealed, raw):
    monkeypatch.setenv("PERFENG_TEST_SOPS", str(Path(__file__)))
    monkeypatch.setattr(
        hashlib,
        "file_digest",
        lambda *_: Mock(hexdigest=lambda: SOPS if change != "binary" else "other"),
    )
    original = subprocess.run

    def decrypt(cmd, **kwargs):
        if cmd[0] != str(Path(__file__)):
            return original(cmd, **kwargs)
        assert kwargs["input"] == sealed and kwargs["timeout"] <= 30
        assert set(kwargs["env"]) == {"SOPS_AGE_KEY_FILE", "HOME", "PATH"}
        assert change not in (
            "expired",
            "recipients",
            "ciphertext",
            "signature",
            "binary",
        )
        return subprocess.CompletedProcess(
            cmd, int(change == "decrypt"), raw, b"private-canary"
        )

    monkeypatch.setattr(subprocess, "run", decrypt)
