"""Reproduce the builder's predicate and verify its offline Sigstore evidence."""

import base64
import hashlib
import subprocess  # noqa: S404 -- checksum-bound Cosign, no shell
from pathlib import Path
from typing import Any

from handoff._validation import require
from handoff.canonical_json import parse_json
from handoff.errors import Refused
from handoff.trust import Candidate
from ._offline_verifier import OfflineVerifier

COSIGN = "46dbdcb5467a3dfec2526923d0b3365e40c8d9dc00ec23d5aca3437449e8cbfd"
SLSA = "https://slsa.dev/provenance/v1"
FIXTURE_BUILDER = (
    "https://github.com/stanimirivanov/perfeng-deploy/"
    ".github/workflows/qualify-candidate.yml@refs/heads/main"
)
TOOLS = {
    "https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl": "a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989",
    "https://get.helm.sh/helm-v4.1.4-linux-amd64.tar.gz": "70b2c30a19da4db264dfd68c8a3664e05093a361cefd89572ffb36f8abfa3d09",
}


def provenance_predicate(index: dict[str, Any], signer: str) -> dict[str, Any]:
    """Build the complete SLSA v1 predicate from the retained release index."""
    revisions = {
        (
            "https://github.com/stanimirivanov/perfeng-deploy.git",
            index["deployRevision"],
        ),
        *((row["repository"], row["revision"]) for row in index["applications"]),
    }
    sources = [{"uri": u, "digest": {"gitCommit": r}} for u, r in sorted(revisions)]
    tools = [{"uri": u, "digest": {"sha256": h}} for u, h in sorted(TOOLS.items())]
    build_type = "https://github.com/stanimirivanov/perfeng-deploy/release/v2"
    if signer == FIXTURE_BUILDER:
        # The synthetic graph enters the packer directly, without Helm or kubectl.
        tools = [
            {
                "uri": "https://github.com/stanimirivanov/perfeng-deploy/blob/"
                + index["deployRevision"]
                + "/qualification/input.json",
                "digest": {
                    "sha256": "8640e3fd2a399295da15cbe072e0a259548fab41d4b5efc34c7ade0eba915a4f"
                },
            },
            {
                "uri": "https://github.com/astral-sh/python-build-standalone/releases/download/"
                "20260929/cpython-3.12.14%2B20260929-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
                "digest": {
                    "sha256": "ef605200f8174e87ecfc308e52a88127543f85dd5c940dc5e92cab244b98a003"
                },
            },
        ]
        build_type += "/qualification-fixture"
    return {
        "buildDefinition": {
            "buildType": build_type,
            "externalParameters": {"target": index["target"]},
            "internalParameters": {},
            "resolvedDependencies": sources + tools,
        },
        "runDetails": {"builder": {"id": signer}},
    }


def _claims(bundle: Path, approval: Candidate, predicate: dict[str, Any]) -> None:
    data = parse_json(bundle.read_bytes())
    proof = data.get("verificationMaterial", {})
    entries = proof.get("tlogEntries") if isinstance(proof, dict) else None
    if not isinstance(entries, list) or len(entries) != 1:
        raise Refused("missing inclusion evidence")
    entry = entries[0]
    inclusion = entry.get("inclusionProof") if isinstance(entry, dict) else None
    require(
        isinstance(inclusion, dict) and inclusion.get("checkpoint"),
        "missing signed checkpoint",
    )
    envelope = data.get("dsseEnvelope")
    if (
        not isinstance(envelope, dict)
        or envelope.get("payloadType") != "application/vnd.in-toto+json"
    ):
        raise Refused("invalid provenance envelope")
    try:
        stmt = parse_json(base64.b64decode(envelope["payload"], validate=True))
    except (TypeError, KeyError, ValueError) as exc:
        raise Refused("invalid provenance payload") from exc
    package, digest = approval.descriptor.split("@")
    require(
        stmt.get("_type") == "https://in-toto.io/Statement/v1"
        and stmt.get("predicateType") == SLSA,
        "wrong statement type",
    )
    require(
        stmt.get("subject") == [{"name": package, "digest": {"sha256": digest[7:]}}],
        "wrong provenance subject",
    )
    require(stmt.get("predicate") == predicate, "wrong builder or release materials")


def verifier_inputs(
    enrollment: Path, approval: Candidate, *, staging: Path | None = None
) -> tuple[Path, Path]:
    """Verify enrolled Cosign and trust bytes and optionally snapshot them for mounting."""
    binary = enrollment / "cosign-linux-amd64"
    root = enrollment / "trusted-root.json"
    try:
        root_bytes = root.read_bytes()
    except OSError as exc:
        raise Refused(
            "cannot read trusted-root.json; ask Operations to restore the current policy-bound trust root"
        ) from exc
    require(
        "sha256:" + hashlib.sha256(root_bytes).hexdigest()
        == approval.trusted_root_digest,
        "trusted root mismatch; ask Operations for the root bound by the current signed policy",
    )
    try:
        binary_bytes = binary.read_bytes()
    except OSError as exc:
        raise Refused(
            "cannot read cosign-linux-amd64; restore the enrolled Cosign 3.0.2 executable"
        ) from exc
    require(
        hashlib.sha256(binary_bytes).hexdigest() == COSIGN,
        "Cosign checksum mismatch; restore the enrolled Cosign 3.0.2 executable",
    )
    if staging is not None:
        binary = staging / binary.name
        root = staging / root.name
        binary.write_bytes(binary_bytes)
        binary.chmod(0o500)
        root.write_bytes(root_bytes)
        root.chmod(0o400)
    return binary, root


def _cosign_args(
    approval: Candidate, root: Path, bundle: Path, descriptor: Path
) -> list[str]:
    return [
        "verify-blob-attestation",
        "--offline",
        "--type",
        "slsaprovenance1",
        "--new-bundle-format",
        "--trusted-root",
        str(root),
        "--bundle",
        str(bundle),
        "--certificate-identity",
        approval.signer,
        "--certificate-oidc-issuer",
        approval.issuer,
        str(descriptor),
    ]


def attest(
    verifier: Path | OfflineVerifier,
    layout: Path,
    bundle: Path,
    approval: Candidate,
    index: dict[str, Any],
) -> None:
    _claims(bundle, approval, provenance_predicate(index, approval.signer))
    descriptor = layout / "descriptor.json"
    if isinstance(verifier, OfflineVerifier):
        args = _cosign_args(
            approval,
            Path("/trusted-root.json"),
            Path("/attestation.json"),
            Path("/descriptor.json"),
        )
        verifier.run(args, bundle, descriptor)
        return
    binary, root = verifier_inputs(verifier, approval)
    try:
        subprocess.run(  # noqa: S603 -- checksum-pinned executable
            [
                str(binary.resolve()),
                *_cosign_args(
                    approval, root.resolve(), bundle.resolve(), descriptor.resolve()
                ),
            ],
            cwd=layout,
            env={"HOME": str(layout)},
            timeout=60,
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused("offline provenance verification failed") from exc
