"""Resolve a release under independently enrolled Operations trust."""

import base64
import re
import subprocess  # noqa: S404 -- read-only Git plumbing against the enrolled local mirror
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._approval_proof import membership, replay
from ._oci import SHA256
from .canonical_json import parse_json
from .errors import Refused, Code

__all__ = ["Approval", "Candidate", "resolve_approval"]

_LIMIT = 256 * 1024
_PACKAGE = re.compile(
    r"ghcr\.io/(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)+[a-z0-9]+(?:[._-][a-z0-9]+)*"
)
_POLICY = "application/vnd.perfeng.policy.v1+json"
_APPROVAL = "application/vnd.perfeng.approval.v1+json"


@dataclass(frozen=True, kw_only=True)
class Candidate:
    """Proposed published references and the signed policy for checking their build evidence."""

    project: str
    descriptor: str
    bundle: str
    signer: str
    issuer: str
    trusted_root_digest: str
    policy_bytes: bytes
    approval_commit: str

    @classmethod
    def from_policy(cls, directory: Path, descriptor: str, bundle: str) -> "Candidate":
        """Resolve the current builder policy before an approval exists."""
        enrollment, key = _enrollment(directory)
        prefix = enrollment["package"] + "@"
        for ref in (descriptor, bundle):
            _check(
                ref.startswith(prefix) and SHA256.fullmatch(ref[len(prefix) :]),
                "candidate outside enrolled package",
            )
        raw = _read(directory / "policy.dsse.json")
        policy = _verified(raw, _POLICY, key)
        _policy(policy, enrollment, descriptor[len(prefix) :], datetime.now(UTC))
        return cls(
            project=enrollment["project"],
            descriptor=descriptor,
            bundle=bundle,
            signer=policy["signer"],
            issuer=policy["issuer"],
            trusted_root_digest=policy["trustedRootDigest"],
            policy_bytes=raw,
            approval_commit=policy["approvalCommit"],
        )

    def signing_payload(self, directory: Path, checkout: Path) -> dict[str, str]:
        """Preserve any existing signed decision, including one committed before policy issuance."""
        enrollment, key = _enrollment(directory)
        _check(
            enrollment["project"] == self.project, "enrollment changed during review"
        )
        digest = self.descriptor.rsplit("@", 1)[1]
        path = f"projects/{self.project}/approvals/sha256/{digest[7:]}.dsse.json"
        raw = _existing_record(checkout, path, self.approval_commit)
        payload = {
            "project": self.project,
            "descriptor": self.descriptor,
            "bundle": self.bundle,
        }
        now = datetime.now(UTC)
        if raw is not None:
            old = _verified(raw, _APPROVAL, key)
            _check(
                set(old) == {*payload, "approvedAt"}
                and all(old.get(k) == v for k, v in payload.items()),
                "existing approval conflicts with candidate",
            )
            _check(_utc(old, "approvedAt") <= now, "approval time is in the future")
            return {**payload, "approvedAt": _text(old, "approvedAt")}
        return {**payload, "approvedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ")}


@dataclass(frozen=True, kw_only=True)
class Approval(Candidate):
    """Operations-approved candidate at the selected policy commit."""

    approved_at: datetime
    version: int
    approval_bytes: bytes
    membership_bytes: bytes

    def installer_selection(self, directory: Path) -> bytes:
        """Read the exact sibling selection at the same authenticated policy commit."""
        digest = self.descriptor.rsplit("@", 1)[1]
        return _approval_at(
            directory / "approvals",
            self.approval_commit,
            self.project,
            digest,
            installer=True,
        )[0]


def _check(condition: object, reason: str, *, code: Code = Code.INPUT) -> None:
    if not condition:
        raise Refused(reason, code=code)


def _text(obj: dict[str, Any], field: str) -> str:
    value = obj.get(field)
    if not isinstance(value, str) or not value:
        raise Refused("missing or invalid trust record field")
    return value


def _version(obj: dict[str, Any], field: str) -> int:
    value = obj.get(field)
    if type(value) is not int or value < 1:
        raise Refused("invalid policy version")
    return value


def _utc(obj: dict[str, Any], field: str) -> datetime:
    value = _text(obj, field)
    _check(
        re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value),
        "invalid UTC timestamp",
    )
    try:
        return datetime.fromisoformat(value)
    except ValueError as exc:
        raise Refused("invalid UTC timestamp") from exc


def _b64(obj: dict[str, Any], field: str) -> bytes:
    try:
        return base64.b64decode(_text(obj, field), validate=True)
    except Refused:
        raise
    except ValueError as exc:
        raise Refused("invalid trust record encoding") from exc


def _read(path: Path) -> bytes:
    try:
        with path.open("rb") as stream:
            raw = stream.read(_LIMIT + 1)
    except OSError as exc:
        raise Refused("enrollment or signed policy unavailable") from exc
    _check(len(raw) <= _LIMIT, "trust record exceeds size limit")
    return raw


def _verified(raw: bytes, kind: str, key: Ed25519PublicKey) -> dict[str, Any]:
    envelope = parse_json(raw)
    _check(
        set(envelope) == {"payloadType", "payload", "signatures"}
        and envelope["payloadType"] == kind,
        "unexpected DSSE envelope",
    )
    signatures = envelope["signatures"]
    _check(
        isinstance(signatures, list)
        and len(signatures) == 1
        and isinstance(signatures[0], dict),
        "one Operations signature required",
    )
    payload = _b64(envelope, "payload")
    prefix = f"DSSEv1 {len(kind)} {kind} {len(payload)} ".encode()
    try:
        key.verify(_b64(signatures[0], "sig"), prefix + payload)
    except InvalidSignature as exc:
        raise Refused("invalid Operations signature") from exc
    return parse_json(payload)


def _git(repo: Path, *args: str, command: str = "cat-file") -> bytes:
    try:
        return subprocess.check_output(  # noqa: S603 -- arguments are fixed plumbing or validated object identifiers
            [
                "/usr/bin/git",
                "--no-replace-objects",
                "-C",
                str(repo),
                command,
                *args,
            ],
            env={
                "GIT_ALLOW_PROTOCOL": "",
                "GIT_NO_LAZY_FETCH": "1",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CEILING_DIRECTORIES": str(repo.parent.resolve()),
            },
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused("approval unavailable at policy commit") from exc


def _existing_record(checkout: Path, path: str, commit: str) -> bytes | None:
    _check(
        _git(checkout, "-t", "HEAD") == b"commit\n",
        "select the Operations approval checkout",
    )
    try:
        _git(checkout, "--is-ancestor", commit, "HEAD", command="merge-base")
    except Refused as exc:
        raise Refused(
            "approval checkout must descend from the signed policy commit"
        ) from exc
    _check(
        _git(checkout, "--is-shallow-repository", command="rev-parse") == b"false\n",
        "complete approval history required",
    )
    history = _git(
        checkout,
        "--no-show-signature",
        "--full-history",
        "-2",
        "--format=%H",
        "HEAD",
        "--",
        path,
        command="log",
    ).splitlines()
    _check(
        len(history) <= 1, "modified or removed approval requires Operations resolution"
    )
    committed = _git(checkout, "HEAD", "--", path, command="ls-tree")
    file = checkout / path
    if committed or file.exists() or file.is_symlink():
        _check(
            not file.is_symlink() and file.is_file(),
            "existing approval requires Operations resolution",
        )
        raw = _read(file)
        if committed:
            _check(
                raw == _git(checkout, "blob", f"HEAD:{path}"),
                "approval checkout conflict",
            )
        return raw
    _check(not history, "previously removed approval requires Operations resolution")
    return None


def _approval_at(
    repo: Path, commit: str, project: str, digest: str, *, installer: bool = False
) -> tuple[bytes, bytes]:
    def read(kind: str, oid: str) -> bytes:
        _check(
            _git(repo, "-t", oid).strip() == kind.encode(), "unexpected Git object type"
        )
        _check(
            int(_git(repo, "-s", oid)) <= _LIMIT, "approval object exceeds size limit"
        )
        return _git(repo, kind, oid)

    return membership(commit, project, digest, read, installer=installer)


def _allowed(policy: dict[str, Any], field: str, identity: str) -> None:
    denied = policy.get(field)
    if not isinstance(denied, list) or not all(
        isinstance(item, str) and item for item in denied
    ):
        raise Refused("invalid revocation list")
    if field == "deniedReleases":
        _check(all(SHA256.fullmatch(item) for item in denied), "invalid revoked digest")
    _check(identity not in denied, "policy denies release or signer")


def _policy(
    policy: dict[str, Any], enrollment: dict[str, Any], digest: str, now: datetime
) -> None:
    _check(
        set(policy)
        == {
            "project",
            "version",
            "issuedAt",
            "expiresAt",
            "approvalCommit",
            "issuer",
            "signer",
            "trustedRootDigest",
            "deniedReleases",
            "deniedSigners",
        },
        "unsupported policy fields",
    )
    _check(policy["project"] == enrollment["project"], "wrong policy project")
    _check(
        _version(policy, "version") >= _version(enrollment, "minimumVersion"),
        "policy below enrolled version",
    )
    issued = _utc(policy, "issuedAt")
    _check(
        now.tzinfo is not None
        and issued <= now < _utc(policy, "expiresAt")
        and now - issued < timedelta(days=1),
        "policy outside freshness window",
        code=Code.POLICY_TIME,
    )
    _allowed(policy, "deniedReleases", digest)
    _allowed(policy, "deniedSigners", _text(policy, "signer"))
    _check(
        SHA256.fullmatch(_text(policy, "trustedRootDigest")),
        "invalid trusted-root digest",
    )
    _check(
        re.fullmatch(r"[a-f0-9]{40}", _text(policy, "approvalCommit")),
        "invalid approval commit",
    )
    _text(policy, "issuer")


def _enrollment(directory: Path) -> tuple[dict[str, Any], Ed25519PublicKey]:
    record = parse_json(_read(directory / "enrollment.json"))
    _check(
        set(record) == {"project", "package", "minimumVersion", "operationsKey"},
        "unsupported enrollment fields",
    )
    _check(
        re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", _text(record, "project")),
        "invalid enrolled project",
    )
    _check(_PACKAGE.fullmatch(_text(record, "package")), "invalid enrolled package")
    raw = _b64(record, "operationsKey")
    _check(len(raw) == 32, "invalid Operations public key")
    return record, Ed25519PublicKey.from_public_bytes(raw)


def resolve_approval(
    directory: Path,
    digest: str,
    *,
    now: datetime | None = None,
    retained: Path | None = None,
) -> Approval:
    """Look up one digest using only enrolled policy, Operations trust and retained Git objects."""
    _check(SHA256.fullmatch(digest), "select one SHA-256 descriptor digest")
    enrollment, key = _enrollment(directory)
    raw_policy = _read(directory / "policy.dsse.json")
    policy = _verified(raw_policy, _POLICY, key)
    _policy(policy, enrollment, digest, now or datetime.now(UTC))
    commit = _text(policy, "approvalCommit")
    if retained is None:
        raw_approval, proof = _approval_at(
            directory / "approvals", commit, enrollment["project"], digest
        )
    else:
        with (retained / "approval-membership.json").open("rb") as stream:
            proof = stream.read(3 * 1024 * 1024 + 1)
        raw_approval, proof = replay(
            commit,
            enrollment["project"],
            digest,
            proof,
            _read(retained / "approval.dsse.json"),
        )
    record = _verified(raw_approval, _APPROVAL, key)
    _check(
        set(record) == {"project", "descriptor", "bundle", "approvedAt"},
        "unsupported approval fields",
    )
    prefix = enrollment["package"] + "@"
    _check(
        record["project"] == enrollment["project"]
        and record["descriptor"] == prefix + digest,
        "approval differs from selected release",
    )
    bundle = _text(record, "bundle")
    _check(
        bundle.startswith(prefix) and SHA256.fullmatch(bundle[len(prefix) :]),
        "approval bundle outside enrolled package",
    )
    approved = _utc(record, "approvedAt")
    _check(approved <= _utc(policy, "issuedAt"), "approval postdates selecting policy")
    return Approval(
        project=enrollment["project"],
        descriptor=record["descriptor"],
        bundle=bundle,
        approved_at=approved,
        signer=policy["signer"],
        issuer=policy["issuer"],
        trusted_root_digest=policy["trustedRootDigest"],
        version=policy["version"],
        policy_bytes=raw_policy,
        approval_commit=commit,
        approval_bytes=raw_approval,
        membership_bytes=proof,
    )
