"""Private, synthetic Storage authorization for one encrypted package."""

from dataclasses import dataclass
from hashlib import sha256
import json

import jwt

ISSUER = "urn:perfeng:fixture:storage"
DESTINATION = "perf-platform/perfeng-s3-server-auth-v3"


@dataclass(frozen=True)
class Selection:
    version: str
    target: str
    descriptor: str
    recipients: tuple[str, ...]

    def claims(self, ciphertext):
        return {
            "iss": ISSUER,
            "aud": self.target,
            "sub": sha256(ciphertext).hexdigest(),
            "version": self.version,
            "descriptor": self.descriptor,
            "destination": DESTINATION,
            "recipients": list(self.recipients),
        }

    def unpack(self, raw):
        document = json.loads(raw)
        body = document.pop("body")
        if (
            not isinstance(body, str)
            or not body
            or document
            != {
                "target": self.target,
                "version": self.version,
                "descriptor": self.descriptor,
                "destination": DESTINATION,
            }
        ):
            raise ValueError("decrypted Storage scope differs")
        return body.encode()


def authorize(signer, selection, ciphertext, *, expires):
    """Only the synthetic issuer holds the signing key."""
    return jwt.encode(
        {**selection.claims(ciphertext), "exp": expires}, signer, algorithm="EdDSA"
    )


def verify(public, token, selection, ciphertext):
    claims = jwt.decode(
        token,
        public,
        algorithms=["EdDSA"],
        issuer=ISSUER,
        audience=selection.target,
        options={"require": ["exp", "iss", "aud", "sub"], "strict_aud": True},
    )
    if type(claims.pop("exp")) is not int or claims != selection.claims(ciphertext):
        raise ValueError("Storage authorization differs from selection")


def require_compatible(current, previous):
    """Review credential layout separately from release-specific provenance."""

    def layout(rows):
        return sorted(
            (
                row["namespace"],
                row["kind"],
                row["name"],
                row["role"],
                row["stage"],
                sorted(row["keys"]),
            )
            for row in rows
            if "Storage" in row["role"]
        )

    selected = layout(current)
    if not selected or selected != layout(previous):
        raise ValueError("hold rollback on different Storage requirements")
