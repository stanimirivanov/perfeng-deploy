"""Verify an anonymous checkout in private staging before exposing its layout."""

import tempfile
from pathlib import Path

from handoff.acquire import acquire
from handoff.canonical_json import encode
from handoff.oci_release import verified_index
from handoff.registry import Registry
from handoff.trust import Approval, resolve_approval
from handoff._validation import require
from ._handoff import graph, unpack
from ._provenance import attest


def acquire_public(
    enrollment: Path, digest: str, output: Path, approval: Approval
) -> dict[str, str]:
    """Select both OCI roots from the signed approval and recheck trust at commit."""
    reader = Registry.anonymous_checkout()
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "verified"
        stage.mkdir(mode=0o700)
        layout = stage / "layout"
        archive = Path(temp) / "handoff.tar"
        with archive.open("xb") as stream:
            acquire(reader, stream, approval.descriptor, approval.bundle)
        unpack(archive, layout / "blobs/sha256")
        proof = graph(layout, approval, public=True)
        index = verified_index(layout, digest, public=True)
        attest(enrollment, layout, proof, approval, index)
        receipt = {"descriptor": approval.descriptor, "bundle": approval.bundle}
        (stage / "receipt.json").write_bytes(encode(receipt))
        (stage / "policy.dsse.json").write_bytes(approval.policy_bytes)
        (stage / "approval.dsse.json").write_bytes(approval.approval_bytes)
        (stage / "approval-membership.json").write_bytes(approval.membership_bytes)
        require(
            resolve_approval(enrollment, digest) == approval,
            "policy changed during verification",
        )
        stage.rename(output)
    return receipt
