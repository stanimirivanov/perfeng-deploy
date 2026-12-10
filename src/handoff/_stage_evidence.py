"""Verify stage owner evidence with registered JWT claims and enrolled JWKs."""

from base64 import urlsafe_b64encode
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

import jwt
from jwt.exceptions import (
    ExpiredSignatureError,
    ImmatureSignatureError,
    InvalidAudienceError,
    InvalidIssuerError,
    InvalidSignatureError,
    InvalidSubjectError,
    PyJWTError,
)

from ._root_preview import Doc
from .canonical_json import encode, parse_json
from .errors import Refused

AUDIENCE = "https://github.com/stanimirivanov/perfeng-deploy#verify-stage"
JWT_TYPE = "perfeng-stage-evidence+jwt"
ALGORITHM = "ES256"
JWKS = "stage-owner-jwks.json"
LIMIT = 64 * 1024
JWT_REFUSALS: dict[type[PyJWTError], str] = {
    ExpiredSignatureError: "owner JWT expired; request current evidence",
    ImmatureSignatureError: "owner JWT is not yet valid; check the owner and verifier clocks",
    InvalidIssuerError: "owner JWT issuer differs from the enrolled owner",
    InvalidAudienceError: "owner JWT audience differs from the stage verifier",
    InvalidSubjectError: "owner JWT scope differs from this release, target, stage or object version",
    InvalidSignatureError: "owner JWT signature is invalid or unauthorized",
}


def read_private(path: Path) -> bytes:
    """Read a bounded evidence or trust input without exposing its contents."""
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if not raw or len(raw) > LIMIT:
        raise Refused("empty or oversized stage evidence input")
    return raw


def named_information(value: object) -> str:
    """Name retained V1 JSON bytes using the RFC 6920 SHA-256 URI form."""
    digest = urlsafe_b64encode(sha256(encode(value)).digest()).rstrip(b"=")
    return "ni:///sha-256;" + digest.decode("ascii")


def owner_claims(scope: Doc, role: str) -> dict[str, str]:
    """Select the issuer from the registered target and exact released role."""
    return {
        "iss": named_information([scope["targetUid"], role]),
        "aud": AUDIENCE,
        "sub": named_information(scope),
    }


def enrolled_keys(enrollment: Path) -> list[Doc]:
    """Read the independent JWK Set from Operations custody."""
    try:
        raw = read_private(enrollment / JWKS)
    except FileNotFoundError:
        return []
    keys = parse_json(raw).get("keys")
    if not isinstance(keys, list) or not all(isinstance(key, dict) for key in keys):
        raise Refused("invalid owner JWK Set; ask Operations to verify enrollment")
    return keys


def issuer_key(keys: list[Doc], issuer: str) -> jwt.PyJWK:
    """Resolve the expected issuer using enrollment alone."""
    matches = [key for key in keys if key.get("kid") == issuer]
    if len(matches) != 1:
        raise Refused(
            "owner key missing or ambiguous; ask Operations to enroll the owner"
        )
    key = matches[0]
    if (
        key.get("kty") != "EC"
        or key.get("crv") != "P-256"
        or key.get("alg", ALGORITHM) != ALGORITHM
        or key.get("use", "sig") != "sig"
        or key.get("key_ops", ["verify"]) != ["verify"]
        or "d" in key
    ):
        raise Refused("expected an enrolled ES256 public signing key")
    try:
        return jwt.PyJWK.from_dict(key, algorithm=ALGORITHM)
    except (PyJWTError, ValueError, TypeError) as exc:
        raise Refused(
            "invalid owner public key; ask Operations to verify enrollment"
        ) from exc


@dataclass(frozen=True)
class OwnerEvidence:
    """One exact token and its independently resolved verification inputs."""

    token: bytes
    key: jwt.PyJWK
    claims: dict[str, str]

    def verify(self) -> None:
        """Use PyJWT for JOSE authentication and registered claim validation."""
        try:
            checked = jwt.decode_complete(
                self.token,
                key=self.key,
                algorithms=[ALGORITHM],
                issuer=self.claims["iss"],
                audience=self.claims["aud"],
                subject=self.claims["sub"],
                options={"require": ["iss", "aud", "sub", "iat", "exp"]},
            )
        except PyJWTError as exc:
            message = JWT_REFUSALS.get(
                type(exc), "invalid owner JWT; request valid signed evidence"
            )
            raise Refused(message) from exc
        if checked["header"].get("typ") != JWT_TYPE:
            raise Refused("owner JWT has the wrong token type")
        claims = checked["payload"]
        for field in ("iat", "exp", "nbf"):
            if field in claims and type(claims[field]) is not int:
                raise Refused(
                    "invalid owner JWT NumericDate; request valid signed evidence"
                )


def verify_evidence(
    directory: Path, keys: list[Doc], requirement_digest: str, claims: dict[str, str]
) -> OwnerEvidence:
    """Read and authenticate the token for a concrete released row."""
    try:
        raw = read_private(directory / (requirement_digest[7:] + ".jwt"))
    except OSError as exc:
        raise Refused("owner evidence unavailable; request a signed owner JWT") from exc
    evidence = OwnerEvidence(raw.strip(), issuer_key(keys, claims["iss"]), claims)
    evidence.verify()
    return evidence
