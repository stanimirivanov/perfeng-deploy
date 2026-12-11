"""Verify the independently observed original Job and committed database ledger."""

from datetime import datetime
import re
from pathlib import Path

from ._root_preview import Doc, digest_of
from ._stage_evidence import (
    OwnerEvidence,
    enrolled_keys,
    issuer_key,
    owner_claims,
    read_private,
)
from ._validation import mapping, objects, require
from .canonical_json import parse_json
from .errors import Refused


def timestamp(value: object) -> datetime:
    """Require a timezone-qualified timestamp from PostgreSQL or Kubernetes."""
    if isinstance(value, str):
        try:
            result = datetime.fromisoformat(value)
            if result.utcoffset() is not None:
                return result
        except ValueError as exc:
            raise Refused("migration result has an invalid timestamp; hold") from exc
    raise Refused("migration result has no qualified timestamp; hold")


def committed_rows(result: Doc, live: Doc, expected: str) -> list[Doc]:
    """Compare the committed ledger to the DBA-reviewed inventory and run window."""
    status = mapping(live.get("status"), "migration Job status")
    conditions = objects(status.get("conditions"), "migration Job conditions")
    require(
        status.get("succeeded") == 1
        and any(
            c.get("type") == "Complete" and c.get("status") == "True"
            for c in conditions
        )
        and not any(
            c.get("type") == "Failed" and c.get("status") == "True" for c in conditions
        ),
        "migration Job has no verified successful completion; hold",
    )
    start, end = (
        timestamp(status.get("startTime")),
        timestamp(status.get("completionTime")),
    )
    rows = objects(result.get("rows"), "committed migration ledger")
    versions = []
    for row in rows:
        version, checksum = row.get("version"), row.get("sha256")
        require(
            set(row) == {"version", "sha256", "applied_at"}
            and isinstance(version, str)
            and re.fullmatch(r"[0-9][a-zA-Z0-9_.-]*\.sql", version)
            and isinstance(checksum, str)
            and re.fullmatch(r"[a-f0-9]{64}", checksum)
            and start <= timestamp(row.get("applied_at")) <= end,
            "migration ledger differs or predates the original Job; hold",
        )
        versions.append({"version": version, "sha256": checksum})
    require(
        rows
        and len({row["version"] for row in rows}) == len(rows)
        and digest_of(versions) == expected,
        "migration ledger does not match the reviewed versions and checksums; hold",
    )
    return rows


def verify_result(
    enrollment: Path, scope: Doc, uid: str, live: Doc, observation: Path
) -> list[Doc]:
    """Authenticate the DBA's separate audit and database observation."""
    try:
        received = parse_json(read_private(observation))
    except OSError as exc:
        raise Refused("independent database observation unavailable; hold") from exc
    result = mapping(received.get("result"), "migration destination observation")
    require(
        result.get("jobUid") == uid
        and result.get("database") == "perfeng"
        and result.get("schema") == "perfeng_control"
        and result.get("tlsVerified") is True
        and result.get("emptyBeforeCreate") is True,
        "original Job UID or destination evidence differs; hold",
    )
    token = received.get("jwt")
    if not isinstance(token, str) or not token.isascii():
        raise Refused("missing signed database observation; hold")
    claims = owner_claims(
        {"targetUid": scope["target-uid"], "migration": scope, "observation": result},
        "Database",
    )
    key = issuer_key(enrolled_keys(enrollment), claims["iss"])
    OwnerEvidence(token.encode("ascii"), key, claims).verify()
    return committed_rows(result, live, scope["ledger-digest"])
