"""Authenticate a disposable Storage snapshot before either role decrypts it."""

from dataclasses import dataclass
from base64 import b64encode
from .dispatch import send_claimed
from .canonical_json import encode
import hashlib
import os
from pathlib import Path
import subprocess  # noqa: S404 -- fixed SOPS invocation

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import jwt

from handoff.canonical_json import parse_json
from ._validation import require_access as need
from .errors import Refused, Code
from typing import Any

Document = dict[str, Any]
__all__ = ["delivery", "ServerInput", "verify_sops"]
CLAIM = "e3-server-dispatch"

SOPS = "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b"
ISSUER = "urn:perfeng:fixture:storage"


@dataclass(frozen=True)
class Selection:
    """Only enrollment and released object evidence select a package."""

    target: str
    descriptor: str
    version: str
    destination: str

    def authenticate(self, trust: Document, token: bytes, sealed: bytes) -> None:
        """Check exact signed scope and restrict key providers before decryption."""
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust["publicKey"]))
        try:
            claims = jwt.decode(
                token,
                public,
                algorithms=["EdDSA"],
                issuer=ISSUER,
                audience=self.target,
                options={"require": ["exp", "sub"], "strict_aud": True},
            )
        except jwt.InvalidTokenError:
            raise Refused(
                "Storage authorization invalid or expired; refresh the signed package",
                code=Code.ACCESS,
            ) from None
        recipients = trust["recipients"]
        need(
            type(claims.pop("exp")) is int
            and claims
            == {
                "iss": ISSUER,
                "aud": self.target,
                "sub": hashlib.sha256(sealed).hexdigest(),
                "version": self.version,
                "descriptor": self.descriptor,
                "destination": self.destination,
                "recipients": recipients,
            },
            "Storage authorization differs from enrollment",
        )
        metadata = parse_json(sealed)["sops"]
        need(
            len(recipients) == 2
            and len(set(recipients)) == 2
            and sorted(key["recipient"] for key in metadata["age"]) == recipients
            and not any(
                metadata.get(k)
                for k in ("key_groups", "kms", "gcp_kms", "azure_kv", "hc_vault", "pgp")
            ),
            "expected only the enrolled operator and recovery recipients",
        )

    def content(self, raw: bytes) -> str:
        """Require the decrypted scope to match the separately signed selection."""
        document = parse_json(raw)
        body = document.pop("body")
        need(
            isinstance(body, str)
            and bool(body)
            and document
            == {
                "target": self.target,
                "version": self.version,
                "descriptor": self.descriptor,
                "destination": self.destination,
            },
            "private package differs from the enrolled requirement",
        )
        return str(body)


def verify_sops(binary: Path) -> None:
    """Check the pinned Storage executable bytes without decrypting an input."""
    with binary.open("rb") as stream:
        need(
            hashlib.file_digest(stream, "sha256").hexdigest() == SOPS,
            "expected pinned SOPS 3.13.3",
        )


def decrypt(sealed: bytes, key: Path) -> bytes:
    """Use only the selected age identity, without inheriting cloud credentials."""
    binary = Path(
        os.environ["PERFENG_SOPS"]
        if "PERFENG_SOPS" in os.environ
        else os.environ["PERFENG_TEST_SOPS"]
    ).resolve(strict=True)
    verify_sops(binary)
    result = subprocess.run(  # noqa: S603 -- checksum verified executable
        [
            str(binary),
            "decrypt",
            "--input-type",
            "json",
            "--output-type",
            "json",
            "/dev/stdin",
        ],
        input=sealed,
        capture_output=True,
        timeout=30,
        env={
            "SOPS_AGE_KEY_FILE": str(key.resolve()),
            "HOME": "/nonexistent",
            "PATH": "/nonexistent",
        },
    )
    need(
        result.returncode == 0,
        "Storage decryption failed; check the enrolled age identity",
    )
    return result.stdout


def delivery(
    path: Path,
    enrollment: Path,
    scope: dict[str, str],
    version: str,
    *,
    recovery: bool = False,
) -> str:
    """Open one bounded ciphertext snapshot without staging decrypted files."""
    with path.open("rb") as stream:
        sealed = stream.read(1024 * 1024 + 1)
    need(len(sealed) <= 1024 * 1024, "oversized private package")
    selection = Selection(
        scope["targetUid"],
        scope["descriptor"],
        version,
        scope["namespace"] + "/" + scope["secretName"],
    )
    trust = parse_json((enrollment / "storage.json").read_bytes())
    selection.authenticate(
        trust, path.with_name(path.name + ".jwt").read_bytes(), sealed
    )
    key = enrollment / ("recovery.age" if recovery else "operator.age")
    return selection.content(decrypt(sealed, key))


@dataclass(frozen=True)
class ServerInput:
    """A pinned server credential package and the scope proven by the verifier."""

    config: Path
    package: Path
    trust: Path
    scope: dict[str, str]

    def create(self, actor: Document, parameter: Document, claim: Document) -> None:
        """Check approval and spend the one-use claim before sending."""
        config, package, trust, scope = (
            self.config,
            self.package,
            self.trust,
            self.scope,
        )
        ns = scope["namespace"]
        expected = {
            **scope,
            "actor": actor["username"],
            "actorUID": actor["uid"],
            "attempt": parameter["data"]["attempt"],
            "packageVersion": parameter["data"]["packageVersion"],
        }
        need(
            parameter["immutable"] is True
            and parameter["data"]
            == {
                key: expected[key]
                for key in (
                    "actor",
                    "actorUID",
                    "attempt",
                    "packageVersion",
                    "secretName",
                    "secretKey",
                )
            }
            and claim["data"] == expected
            and claim.get("immutable") is False,
            "attempt unavailable, spent or outside approved scope",
        )
        content = delivery(
            package,
            trust,
            scope,
            expected["packageVersion"],
        )
        need(
            isinstance(content, str)
            and bool(parse_json(content.encode()).get("identities")),
            "invalid private server configuration",
        )
        manifest = encode(
            dict(
                apiVersion="v1",
                kind="Secret",
                immutable=True,
                type="Opaque",
                metadata=dict(
                    namespace=ns,
                    name=scope["secretName"],
                    annotations={"perfeng.io/attempt": expected["attempt"]},
                ),
                data={scope["secretKey"]: b64encode(content.encode()).decode()},
            )
        )
        need(claim["metadata"]["name"] == CLAIM, "different dispatch claim")
        send_claimed(
            config, ns, claim, "/api/v1/namespaces/" + ns + "/secrets", manifest
        )
