"""Authenticate value-free, target-scoped evidence from the released owner role."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from shutil import which
import subprocess  # noqa: S404 -- fixed OpenSSH signature verification
from tempfile import TemporaryDirectory

from ._root_preview import Doc, digest_of
from .canonical_json import parse_json
from .errors import Refused

NAMESPACE = "perfeng-stage-evidence-v1"
MAX_AGE = timedelta(minutes=15)
SIGNERS = "stage-allowed-signers"
LIMIT = 64 * 1024


def read_private(path: Path) -> bytes:
    """Read a bounded evidence or trust input without exposing its contents."""
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if not raw or len(raw) > LIMIT:
        raise Refused("empty or oversized stage evidence input")
    return raw


def principal(target_uid: str, role: str) -> str:
    """Select the exact enrolled principal for this target and release role."""
    return digest_of([target_uid, role])[7:] + "@perfeng-stage"


def authenticate(raw: bytes, signature: bytes, signers: bytes, identity: str) -> None:
    """Verify exact evidence bytes with the independently enrolled signers file."""
    executable = which("ssh-keygen")
    if executable is None:
        raise Refused("install OpenSSH to authenticate stage owner evidence")
    with TemporaryDirectory(prefix="perfeng-stage-evidence-") as directory:
        trust = Path(directory) / "allowed"
        sig = Path(directory) / "signature"
        trust.write_bytes(signers)
        sig.write_bytes(signature)
        try:
            subprocess.run(  # noqa: S603 -- OpenSSH is selected from the operator's PATH
                [
                    executable,
                    "-Y",
                    "verify",
                    "-f",
                    str(trust),
                    "-I",
                    identity,
                    "-n",
                    NAMESPACE,
                    "-s",
                    str(sig),
                ],
                input=raw,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused(
                "owner evidence signature is missing, invalid or unauthorized"
            ) from exc


def evidence_time(raw: bytes, expected: Doc) -> datetime:
    """Require the exact released scope and a recent, non-future observation time."""
    claim = parse_json(raw)
    observed_at = claim.pop("observedAt", None)
    if type(claim.get("schemaVersion")) is not int or claim != expected:
        raise Refused(
            "owner evidence scope differs from this release, target, stage or object"
        )
    if not isinstance(observed_at, str):
        raise Refused("owner evidence has no UTC observation time")
    try:
        observed = datetime.strptime(observed_at, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=UTC
        )
    except ValueError as exc:
        raise Refused("owner evidence has no valid UTC observation time") from exc
    check_fresh(observed)
    return observed


def check_fresh(observed: datetime) -> None:
    """Use current trusted UTC time at each check."""
    if not timedelta() <= datetime.now(UTC) - observed < MAX_AGE:
        raise Refused(
            "owner evidence is stale or future-dated; request a fresh observation"
        )


def verify_evidence(
    directory: Path, signers: bytes | None, expected: Doc, identity: str
) -> datetime:
    """Require an authentically signed, current claim for one observed version."""
    stem = expected["requirementDigest"][7:]
    try:
        raw = read_private(directory / (stem + ".json"))
        signature = read_private(directory / (stem + ".json.sig"))
    except OSError as exc:
        raise Refused(
            "owner evidence unavailable; request the claim and detached signature"
        ) from exc
    if signers is None:
        raise Refused(
            "owner evidence trust unavailable; ask Operations to enroll the owner"
        )
    observed = evidence_time(raw, expected)
    authenticate(raw, signature, signers, identity)
    return observed
