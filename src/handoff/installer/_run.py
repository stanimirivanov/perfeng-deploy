"""Read-only Run evidence from the original private session."""

from pathlib import Path
from hashlib import sha256
from typing import Any
from uuid import UUID
import re

from handoff.canonical_json import encode, parse_json
from handoff.delivery.checkout import approved_checkout
from handoff.errors import Refused
from handoff.runs import Attempt, locked_session, selected_request
from ._access import Target
from ._checks import access

READS = ("run-status", "verify-original")
type Document = dict[str, Any]


def _accepted(session: Path, attempt: Attempt) -> tuple[str, Document]:
    release = session / "anonymous"
    enrollment = session / "enrollment"
    registration = parse_json((session / "workloads/registration.json").read_bytes())
    target = Target.parse(registration)
    directory = enrollment / "first-create"
    target.verify(parse_json((directory / (target.uid + ".json")).read_bytes()))
    gateway = parse_json((directory / (target.uid + ".gateway.json")).read_bytes())
    descriptor = parse_json((release / "receipt.json").read_bytes())[
        "descriptor"
    ].partition("@")[2]
    selected = selected_request(approved_checkout(release, descriptor, enrollment))
    bound = attempt.saved["binding"]
    access(
        bound["descriptor"] == descriptor
        and bound["target"] == target.uid == gateway["targetUid"]
        and bound["gateway"] == sha256(encode(gateway)).hexdigest()
        and encode(bound["request"]) == encode(selected),
        "restore the original release, target and Run intent",
    )
    access(
        attempt.receipt.is_file() and not attempt.receipt.is_symlink(),
        "Run acceptance uncertain. Keep the original intent and reconcile with Control Plane",
    )
    return attempt.accepted_id(), selected


def review_run(session: Path, command: str) -> Document:
    """Return only the accepted identifier or verified report measurements."""
    try:
        with locked_session(session):
            attempt = Attempt.resume(session)
            run_id, request = _accepted(session, attempt)
            if command == "verify-original":
                return _verify(attempt.state, run_id, request)
            return dict(runId=run_id, status="accepted")
    except Refused:
        raise
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
    ) as exc:
        raise Refused(
            "Restore the private Run evidence and original session. Never resubmit"
        ) from exc


def _read(path: Path) -> bytes:
    access(
        path.is_file() and not path.is_symlink(),
        "restore the original private report and registration",
    )
    with path.open("rb") as stream:
        raw = stream.read(1048577)
    access(len(raw) <= 1048576, "original evidence exceeds the private review limit")
    return raw


def _verify(state: Path, run_id: str, request: Document) -> Document:
    records = parse_json(_read(state / "artifacts.json"))["artifacts"]
    (ref,) = [
        r
        for r in records
        if r["format"] == "analysis-result/v1" and r["kind"] == "normalized"
    ]
    raw = _read(state / "original.json")
    digest = sha256(raw).hexdigest()
    access(
        ref["runId"] == run_id
        and str(UUID(ref["id"])) == ref["id"]
        and re.fullmatch(r"(s3|https)://[^\s?#]+", ref["uri"])
        and ref["mediaType"] == "application/json"
        and type(ref["sizeBytes"]) is int
        and ref["sizeBytes"] == len(raw)
        and ref["sha256"] == digest,
        "original bytes differ from the Run registration",
    )
    report = parse_json(raw)
    access(
        report["kind"] == "AnalysisResult"
        and type(report["schemaVersion"]) is int
        and report["schemaVersion"] == 1
        and report["testId"] == request["testSuite"]
        and report["runId"] == report["candidateArtifact"]["runId"] == run_id
        and all(report["policy"][k] == v for k, v in request["policy"].items()),
        "original Run or baseline policy differs from the release",
    )
    return dict(runId=run_id, status="verified", sizeBytes=len(raw), sha256=digest)
