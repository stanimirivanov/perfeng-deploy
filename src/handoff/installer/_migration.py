"""Authenticated ledger selection for the disposable read-only migration routes."""

import re
from handoff._migration import MigrationAction, MigrationAttempt, migration
from handoff._root_preview import Doc, digest_of
from handoff._stage_evidence import (
    OwnerEvidence,
    enrolled_keys,
    issuer_key,
    owner_claims,
    read_private,
)
from handoff._stage_verifier import StageReview
from handoff._validation import objects, required_text
from handoff.canonical_json import parse_json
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


def inspect_migration(
    review: StageReview, job: Doc, destination: Doc, command: str
) -> Doc:
    """Bind the Database signature to the actual retained image, target and DB."""
    record = parse_json(read_private(review.enrollment / "migration-ledger.json"))
    attempt = MigrationAttempt(
        required_text(record["attempt"], "migration attempt"),
        required_text(record["writerUid"], "migration writer"),
        _ledger(record),
    )
    attempt.validate()
    scope = dict(
        targetUid=review.target.uid,
        descriptor=review.digest,
        image=job["spec"]["template"]["spec"]["containers"][0]["image"],
        sourceRevision=job["metadata"]["annotations"]["perfeng.io/source-revision"],
        destination=destination,
        attempt=attempt.name,
        writerUid=attempt.writer_uid,
        ledgerDigest=attempt.ledger_digest,
    )
    claims = owner_claims(scope, "Database")
    key = issuer_key(enrolled_keys(review.enrollment), claims["iss"])
    OwnerEvidence(
        required_text(record["jwt"], "DBA signature").encode("ascii"), key, claims
    ).verify()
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
