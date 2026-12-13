"""Read the selected policy from a retained, Operations-approved checkout."""

from dataclasses import dataclass, field
from pathlib import Path

from ._policy_selection import Policy, selected_policy
from ._root_preview import Doc, Target
from ._stage_verifier import StageReview, verify_approved_stage
from .delivery.checkout import ApprovedCheckout, approved_checkout

__all__ = ["PolicyInspection", "inspect_policy"]


@dataclass(frozen=True)
class PolicyInspection:
    """The selected bytes and the read-only preparation input verification context."""

    policy: Policy
    descriptor: str
    target_uid: str
    context: str
    approval_commit: str
    _review: StageReview = field(repr=False)
    _checked: ApprovedCheckout = field(repr=False)

    def stage(self, evidence: Path) -> Doc:
        """Recheck preparation inputs under the same retained release approval."""
        return verify_approved_stage(
            self._review, self._checked, "preparation", evidence
        )


def inspect_policy(
    directory: Path, descriptor: str, enrollment: Path, registration: Path
) -> PolicyInspection:
    """Select the exact policy and bind later observations to the registered target."""
    target = Target.from_registration(registration)
    review = StageReview(directory, descriptor, enrollment, target)
    checked = approved_checkout(directory, descriptor, enrollment)
    return PolicyInspection(
        selected_policy(checked),
        descriptor,
        target.uid,
        target.context,
        checked.approval.approval_commit,
        review,
        checked,
    )
