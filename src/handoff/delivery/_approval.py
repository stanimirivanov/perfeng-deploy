"""Operations-side review of a published candidate and its independently recovered copy."""

from dataclasses import dataclass
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory

from handoff.errors import Refused
from handoff.trust import Candidate
from ._handoff import verify_copy
from ._offline_verifier import OfflineVerifier
from ._provenance import verifier_inputs


@dataclass(frozen=True, slots=True)
class RecoveryCopies:
    """The candidate handoff and a restore supplied independently by Operations."""

    primary: Path
    recovery: Path
    identity: Path


def _check_identity(identity: Path) -> None:
    try:
        info = identity.stat()
    except OSError as exc:
        raise Refused(
            "cannot read the age identity; restore the enrolled decryption credential from Operations custody"
        ) from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) & 0o077
        or not os.access(identity, os.R_OK)
    ):
        raise Refused(
            "age identity permissions invalid; restore an operator-owned private readable identity with Operations"
        )


def prepare_approval(
    enrollment: Path,
    descriptor: str,
    bundle: str,
    copies: RecoveryCopies,
    checkout: Path,
) -> dict[str, str]:
    """Emit the payload for an external Operations signer after both copies pass verification."""
    try:
        selected = Candidate.from_policy(enrollment, descriptor, bundle)
    except Refused as exc:
        raise Refused(
            f"load approval policy: {exc}; ask Operations to verify current enrollment and policy"
        ) from exc
    try:
        same_copy = copies.primary.samefile(copies.recovery)
    except OSError as exc:
        raise Refused(
            "cannot read both release copies; ask Operations to restore the primary and independent recovery inputs"
        ) from exc
    if same_copy:
        raise Refused("supply separate copies of the release")
    _check_identity(copies.identity)
    try:
        with TemporaryDirectory(prefix="perfeng-offline-verifier-") as directory:
            staging = Path(directory)
            verifier_inputs(enrollment, selected, staging=staging)
            container = OfflineVerifier.prepare(enrollment, staging)
            for ciphertext in (copies.primary, copies.recovery):
                verify_copy(
                    enrollment,
                    selected,
                    ciphertext,
                    copies.identity,
                    container=container,
                )
    except OSError as exc:
        raise Refused(
            "offline verifier staging unavailable; select a private local TMPDIR with sufficient space"
        ) from exc
    if Candidate.from_policy(enrollment, descriptor, bundle) != selected:
        raise Refused("policy changed during copy verification")
    return selected.signing_payload(enrollment, checkout)
