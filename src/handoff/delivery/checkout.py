"""Revalidate the anonymous installer's retained output for target inspection."""

from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from handoff._validation import require
from handoff.canonical_json import encode, parse_json
from handoff.oci_release import verified_checkout
from handoff.trust import Approval, resolve_approval
from ._provenance import attest

__all__ = ["ApprovedCheckout", "approved_checkout"]


@dataclass(frozen=True)
class ApprovedCheckout:
    """The graph and handoff re-derived under current Operations approval."""

    root: dict[str, Any]
    enrollment: dict[str, bytes]
    handoff: dict[str, Any]
    stages: list[str]
    approval: Approval
    index: dict[str, Any]
    members: dict[str, bytes]


def approved_root(
    directory: Path, digest: str, enrollment: Path
) -> tuple[dict[str, Any], list[dict[str, Any]], Approval]:
    """Return the root and enrollment graph from the approved retained release."""
    checked = approved_checkout(directory, digest, enrollment)
    return (
        checked.root,
        [parse_json(raw) for raw in checked.enrollment.values()],
        checked.approval,
    )


def approved_checkout(
    directory: Path, digest: str, enrollment: Path
) -> ApprovedCheckout:
    """Bind the installer receipt and retained layout to current Operations authority."""
    approval = resolve_approval(enrollment, digest, retained=directory)
    receipt = encode({"descriptor": approval.descriptor, "bundle": approval.bundle})
    with (directory / "receipt.json").open("rb") as stream:
        require(stream.read(len(receipt) + 1) == receipt, "installer receipt mismatch")
    layout = directory / "layout"
    checked, proof = verified_checkout(layout, approval.descriptor, approval.bundle)
    with TemporaryDirectory(dir=directory.parent) as tmp:
        bundle = Path(tmp) / "proof.json"
        bundle.write_bytes(proof)
        attest(enrollment, layout, bundle, approval, checked.index)
    return ApprovedCheckout(
        checked.root,
        checked.enrollment,
        checked.handoff,
        checked.index["stages"],
        approval,
        checked.index,
        checked.members,
    )
