"""Validate independent evidence for a held migration recovery."""

from datetime import datetime, timedelta
from ipaddress import ip_address
import re
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from ._oci import SHA256
from ._root_create import valid_uid
from ._root_preview import Doc, digest_of
from ._stage_evidence import (
    OwnerEvidence,
    enrolled_keys,
    issuer_key,
    owner_claims,
    read_private,
)
from ._validation import mapping, objects, require, required_text
from .canonical_json import encode, parse_json
from .errors import Refused

MIGRATOR = "perfeng_migration"
POSTGRES_CA_PATH = "/etc/perfeng/postgres-trust/ca.pem"


def read_destination_enrollment(enrollment: Path, target_uid: str, job: Doc) -> Doc:
    """Read and validate the pre-run Operations record against the retained Job."""
    try:
        record = parse_json(read_private(enrollment / "migration-destination.json"))
    except OSError as exc:
        raise Refused("enrolled PostgreSQL destination unavailable; hold") from exc
    expected = mapping(record.get("destination"), "enrolled PostgreSQL destination")
    env = objects(
        job["spec"]["template"]["spec"]["containers"][0].get("env"),
        "reviewed Job migration environment",
    )
    urls = [
        entry.get("value")
        for entry in env
        if entry.get("name") == "PERFENG_DATABASE_URL"
    ]
    require(
        len(urls) == 1,
        "reviewed Job PostgreSQL destination unavailable or ambiguous; hold",
    )
    url = required_text(urls[0], "reviewed Job PostgreSQL URL")
    try:
        address = urlsplit(url)
        reviewed = address.hostname, address.port, address.path
        options = parse_qs(address.query, keep_blank_values=True)
        server = ip_address(
            required_text(expected.get("serverAddress"), "enrolled PostgreSQL address")
        )
    except ValueError as exc:
        raise Refused("invalid reviewed Job PostgreSQL destination; hold") from exc
    system_identifier = expected.get("systemIdentifier")
    ca = expected.get("tlsCaDigest")
    oid = expected.get("databaseOid")
    require(
        set(record) == {"schemaVersion", "targetUid", "destination", "jobControllerUid"}
        and type(record["schemaVersion"]) is int
        and record["schemaVersion"] == 2
        and record["targetUid"] == target_uid
        and valid_uid(record["jobControllerUid"])
        and set(expected)
        == {
            "database",
            "databaseOid",
            "schema",
            "systemIdentifier",
            "serverAddress",
            "tlsCaDigest",
            "tlsHost",
            "tlsMode",
            "tlsPort",
        }
        and expected["database"] == "perfeng"
        and expected["schema"] == "perfeng_control"
        and isinstance(system_identifier, str)
        and re.fullmatch(r"[1-9][0-9]{0,18}", system_identifier)
        and int(system_identifier) < 2**63
        and type(oid) is int
        and 0 < oid < 2**32
        and isinstance(ca, str)
        and SHA256.fullmatch(ca)
        and expected["serverAddress"] == str(server)
        and expected["tlsHost"]
        and expected["tlsMode"] == "verify-full"
        and type(expected["tlsPort"]) is int
        and 0 < expected["tlsPort"] < 65536
        and address.scheme == "postgresql"
        and address.username == MIGRATOR
        and options.keys() <= {"sslmode", "sslrootcert", "connect_timeout"}
        and options.get("sslmode") == [expected["tlsMode"]]
        and options.get("sslrootcert") == [POSTGRES_CA_PATH]
        and reviewed == (expected["tlsHost"], expected["tlsPort"], "/perfeng"),
        "reviewed Job differs from the enrolled PostgreSQL destination; hold",
    )
    return record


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


def job_window(live: Doc) -> tuple[datetime, datetime]:
    """Return the successful Job's whole-second Kubernetes timestamps."""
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
    require(start <= end, "migration Job timestamps are out of order; hold")
    return start, end


def _full_xid(value: object) -> int:
    text = required_text(value, "PostgreSQL transaction ID")
    require(
        re.fullmatch(r"[1-9][0-9]{0,19}", text) and int(text) < 2**64,
        "invalid PostgreSQL transaction ID; hold",
    )
    return int(text)


def _committed_xid(result: Doc) -> int:
    """Check internal PostgreSQL consistency without assigning a writer."""
    before = mapping(result.get("before"), "pre-run transaction snapshot")
    after = mapping(result.get("after"), "post-run transaction snapshot")
    commit = mapping(after.get("transaction"), "observed PostgreSQL transaction")
    lower = _full_xid(before.get("xmax"))
    upper = _full_xid(after.get("xmax"))
    full = _full_xid(commit.get("xid"))
    require(
        "schemaOid" in before and before["schemaOid"] is None,
        "pre-run transaction snapshot does not establish schema absence; hold",
    )
    # A wider interval could contain the same 32-bit row XID in two epochs.
    modulus = 2**32
    require(
        commit.get("status") == "committed" and lower <= full < upper < lower + modulus,
        "database transaction is outside the observed snapshots or has no proven commit; hold",
    )
    xid = full % modulus
    logged = mapping(result.get("execute"), "completed INSERT").get("txid")
    require(
        type(logged) is int and logged == xid and xid >= 3,
        "completed INSERT differs from the committed PostgreSQL transaction; hold",
    )
    return xid


def review_rows(
    result: Doc, expected: str, started_at: datetime, completion_exclusive: datetime
) -> None:
    """Check the signed row inventory and Job window before holding attribution."""
    rows = objects(result.get("rows"), "committed migration ledger")
    xid = _committed_xid(result)
    versions = []
    for row in rows:
        version, checksum = row.get("version"), row.get("sha256")
        require(
            set(row) == {"version", "sha256", "applied_at", "xmin"}
            and isinstance(version, str)
            and re.fullmatch(r"[0-9][a-zA-Z0-9_.-]*\.sql", version)
            and isinstance(checksum, str)
            and re.fullmatch(r"[a-f0-9]{64}", checksum)
            and type(row["xmin"]) is int
            and started_at <= timestamp(row.get("applied_at")) < completion_exclusive,
            "migration ledger differs or falls outside the original Job window; hold",
        )
        require(
            row["xmin"] == xid,
            "migration ledger was written by a different PostgreSQL transaction; hold",
        )
        versions.append({"version": version, "sha256": checksum})
    require(
        rows
        and len({row["version"] for row in rows}) == len(rows)
        and digest_of(versions) == expected,
        "migration ledger does not match the reviewed versions and checksums; hold",
    )


def review_evidence(
    enrollment: Path,
    scope: Doc,
    live: Doc,
    destination_enrollment: Doc,
    observation: Path,
) -> Doc:
    """Authenticate the DBA's separate audit and database observation."""
    try:
        received = parse_json(read_private(observation))
    except OSError as exc:
        raise Refused("independent database observation unavailable; hold") from exc
    result = mapping(received.get("result"), "migration destination observation")
    token = received.get("jwt")
    if not isinstance(token, str) or not token.isascii():
        raise Refused("missing signed database observation; hold")
    claims = owner_claims(
        {"targetUid": scope["target-uid"], "migration": scope, "observation": result},
        "Database",
    )
    key = issuer_key(enrolled_keys(enrollment), claims["iss"])
    OwnerEvidence(token.encode("ascii"), key, claims).verify()
    require(
        type(result.get("schemaVersion")) is int and result["schemaVersion"] == 2,
        "migration recovery needs destination and transaction evidence version 2; hold",
    )
    require(
        result.get("jobUid") == live["metadata"]["uid"],
        "original Job UID differs; hold",
    )
    destination = destination_enrollment["destination"]
    require(
        encode(result.get("destination")) == encode(destination),
        "DBA observation differs from the enrolled PostgreSQL destination; hold",
    )
    start, completion = job_window(live)
    # Kubernetes metav1.Time serializes whole seconds. A database event in
    # the reported completion second can precede actual completion.
    job_completion_exclusive = completion + timedelta(seconds=1)
    review_rows(result, scope["ledger-digest"], start, job_completion_exclusive)
    return result
