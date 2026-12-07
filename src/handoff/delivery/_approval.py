"""Operations-side review of a published candidate and its independently recovered copy."""

from dataclasses import dataclass
from pathlib import Path

from handoff.errors import Refused
from handoff.trust import Candidate
from ._handoff import verify_copy


@dataclass(frozen=True, slots=True)
class RecoveryCopies:
    """The candidate handoff and a restore supplied independently by Operations."""

    primary: Path
    recovery: Path
    identity: Path


def prepare_approval(
    enrollment: Path,
    descriptor: str,
    bundle: str,
    copies: RecoveryCopies,
    checkout: Path,
) -> dict[str, str]:
    """Emit the payload for an external Operations signer after both copies pass verification."""
    selected = Candidate.from_policy(enrollment, descriptor, bundle)
    if copies.primary.samefile(copies.recovery):
        raise Refused("supply separate copies of the release")
    for ciphertext in (copies.primary, copies.recovery):
        verify_copy(enrollment, selected, ciphertext, copies.identity)
    if Candidate.from_policy(enrollment, descriptor, bundle) != selected:
        raise Refused("policy changed during copy verification")
    return selected.signing_payload(enrollment, checkout)
