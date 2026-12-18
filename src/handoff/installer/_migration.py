"""Authenticated ledger selection for the disposable read-only migration routes."""

from pathlib import Path
import re
from handoff._migration_job import ACCOUNT, NAME, NAMESPACE, STAGE, job_uid
from handoff._migration_result import read_destination_enrollment, review_evidence
from handoff._migration import MigrationAction, MigrationAttempt, migration
from handoff._root_preview import Doc, digest_of, byte_digest
from handoff._stage_evidence import (
    OwnerEvidence,
    enrolled_keys,
    issuer_key,
    owner_claims,
    read_private,
)
from handoff._stage_verifier import StageReview
from handoff._validation import objects, required_text
from handoff.canonical_json import Encoding, encode, parse_json
from ._checks import access

READS = ("preview-migration", "observe-migration")


def _ledger(record: Doc) -> str:
    rows = objects(record["rows"], "expected migration ledger")
    names = []
    for row in rows:
        access(
            set(row) == {"version", "sha256"}
            and re.fullmatch(r"[0-9][a-zA-Z0-9_.-]*\.sql", row["version"])
            and re.fullmatch("[a-f0-9]{64}", row["sha256"]),
            "Database: supply the complete ordered migration inventory",
        )
        names.append(row["version"])
    access(
        names and names == sorted(set(names)),
        "Database: check migration order and duplicates",
    )
    return digest_of(rows)


def _signed_attempt(
    enrollment: Path, target: str, descriptor: str, job: Doc, destination: Doc
) -> MigrationAttempt:
    record = parse_json(read_private(enrollment / "migration-ledger.json"))
    attempt = MigrationAttempt(
        required_text(record["attempt"], "migration attempt"),
        required_text(record["writerUid"], "migration writer"),
        _ledger(record),
    )
    attempt.validate()
    scope = dict(
        targetUid=target,
        descriptor=descriptor,
        image=job["spec"]["template"]["spec"]["containers"][0]["image"],
        sourceRevision=job["metadata"]["annotations"]["perfeng.io/source-revision"],
        destination=destination,
        attempt=attempt.name,
        writerUid=attempt.writer_uid,
        ledgerDigest=attempt.ledger_digest,
    )
    claims = owner_claims(scope, "Database")
    key = issuer_key(enrolled_keys(enrollment), claims["iss"])
    OwnerEvidence(
        required_text(record["jwt"], "DBA signature").encode("ascii"), key, claims
    ).verify()
    return attempt


def verify_preview(enrollment: Path, preview: Doc) -> Doc:
    """Check a privately retained preview against Operations and Database records.

    The caller obtains the preview from the authenticated installer. This checks
    ledger selection only and cannot establish release approval or execution.
    """
    _, record = _review_preview(enrollment, preview)
    destination: Doc = record["destination"]
    return destination


def _review_preview(enrollment: Path, preview: Doc) -> tuple[Doc, Doc]:
    body = required_text(preview["requestBody"], "migration request").encode("ascii")
    job = parse_json(body)
    target = required_text(preview["target-uid"], "migration target")
    record = read_destination_enrollment(enrollment, target, job)
    destination: Doc = record["destination"]
    attempt = _signed_attempt(
        enrollment, target, preview["descriptor"], job, destination
    )
    metadata = job["metadata"]
    scope = (
        "descriptor",
        "target-uid",
        "stage",
        "member-digest",
        "attempt",
        "approval-policy",
        "ledger-digest",
        "destination-enrollment-digest",
    )
    access(
        preview["stage"] == STAGE
        and metadata["name"] == preview["job"] == NAME
        and metadata["namespace"] == preview["namespace"] == NAMESPACE
        and all(
            metadata["annotations"]["perfeng.io/" + key] == preview[key]
            for key in scope
        )
        and metadata["ownerReferences"]
        == [
            dict(
                apiVersion="v1",
                kind="ServiceAccount",
                name=ACCOUNT,
                uid=attempt.writer_uid,
            )
        ],
        "Database: recover the original migration Job scope and writer",
    )
    access(
        body == encode(job, Encoding.COMPACT_ASCII) + b"\n"
        and byte_digest(body) == preview["requestDigest"]
        and digest_of(record) == preview["destination-enrollment-digest"]
        and attempt.name == preview["attempt"]
        and attempt.ledger_digest == preview["ledger-digest"],
        "Database: recover the original preview and enrolled migration inventory",
    )
    return job, record


def verify_observation(
    enrollment: Path, preview: Doc, job: Doc, observation: Path
) -> Doc:
    """Authenticate private Database evidence against an enrolled preview and Job.

    Return the verified signed payload for independent comparison. No live
    read, effect attribution or permission to advance follows from this check.
    """
    desired, record = _review_preview(enrollment, preview)
    job_uid(job, desired)
    scope = {k: v for k, v in preview.items() if k not in {"requestBody", "admission"}}
    return review_evidence(enrollment, scope, job, record, observation)


def inspect_migration(
    review: StageReview, job: Doc, destination: Doc, command: str
) -> Doc:
    """Bind the Database signature to the actual retained image, target and DB."""
    attempt = _signed_attempt(
        review.enrollment, review.target.uid, review.digest, job, destination
    )
    evidence = review.directory.parent / "evidence"
    action = MigrationAction(None, None, None)
    if command == "observe-migration":
        action = MigrationAction(
            review.enrollment / "migration-authorization.json",
            None,
            evidence / "migration-observation.json",
        )
    # Extra fields would change the scope signed by the independent DBA.
    return migration(review, attempt, evidence, action)
