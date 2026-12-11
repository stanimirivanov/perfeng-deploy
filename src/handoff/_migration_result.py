"""Verify the independently observed original Job and committed database ledger."""

from datetime import datetime, timedelta
from ipaddress import ip_address
import re
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from ._migration_job import ACTOR, NAME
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
JOB_CONTROLLER = "system:serviceaccount:kube-system:job-controller"
POSTGRES_CA_PATH = "/etc/perfeng/postgres-trust/ca.pem"
XID_MODULUS = 2**32
LEDGER_INSERT_LOG = re.compile(
    r"duration: [0-9]+\.[0-9]{3} ms  execute (?:[a-zA-Z0-9_]+|<unnamed>): "
    r"INSERT INTO perfeng_control\.schema_migrations\(version,sha256\) VALUES \(\$1,\$2\)"
)
TLS_AUTHORIZED_LOG = re.compile(
    r"connection authorized: user=perfeng_migration database=perfeng"
    r"(?: application_name=perfeng-checkout-439-migration)?"
    r" SSL enabled \(protocol=TLSv1\.[23], cipher=[A-Z0-9_-]+, bits=[0-9]+\)"
)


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


def original_pod(
    result: Doc, scope: Doc, job: Doc, start: datetime, controller_uid: str
) -> tuple[Doc, datetime]:
    """Bind the retained Kubernetes records to the accepted request and owner."""
    audit = mapping(result.get("audit"), "original Job create audit")
    pod = mapping(result.get("pod"), "original Job Pod observation")
    before = mapping(result.get("before"), "pre-run database observation")
    requested = timestamp(audit.get("requestReceivedTimestamp"))
    require(
        valid_uid(audit.get("auditID"))
        and audit.get("stage") == "ResponseComplete"
        and audit.get("verb") == "create"
        and audit.get("code") == 201
        and audit.get("requestURI")
        == f"/apis/batch/v1/namespaces/{scope['namespace']}/jobs"
        and audit.get("username") == ACTOR
        and audit.get("creatorUid") == job["metadata"]["ownerReferences"][0]["uid"]
        and audit.get("attempt") == scope["attempt"]
        and audit.get("requestDigest") == scope["requestDigest"]
        and timestamp(before.get("observedAt"))
        < requested
        <= timestamp(audit.get("stageTimestamp"))
        and requested < start + timedelta(seconds=1)
        and "schemaOid" in before
        and before["schemaOid"] is None,
        "original Job audit or pre-run database evidence differs; hold",
    )
    pod_audit = mapping(pod.get("createAudit"), "original Job Pod create audit")
    pod_requested = timestamp(pod_audit.get("requestReceivedTimestamp"))
    pod_create_completed = timestamp(pod_audit.get("stageTimestamp"))
    require(
        valid_uid(pod.get("uid"))
        and pod.get("namespace") == scope["namespace"]
        and pod.get("controller")
        == {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "name": NAME,
            "uid": result["jobUid"],
            "controller": True,
            "blockOwnerDeletion": True,
        }
        and pod["controller"]["controller"] is True
        and pod["controller"]["blockOwnerDeletion"] is True,
        "original Job Pod ownership evidence differs; hold",
    )
    require(
        pod_audit.get("apiVersion") == "audit.k8s.io/v1"
        and pod_audit.get("kind") == "Event"
        and valid_uid(pod_audit.get("auditID"))
        and pod_audit["auditID"] != audit["auditID"]
        and pod_audit.get("level") == "RequestResponse"
        and pod_audit.get("stage") == "ResponseComplete"
        and pod_audit.get("verb") == "create"
        and type(pod_audit.get("code")) is int
        and pod_audit["code"] == 201
        and pod_audit.get("requestURI")
        == f"/api/v1/namespaces/{scope['namespace']}/pods"
        and pod_audit.get("username") == JOB_CONTROLLER
        and pod_audit.get("creatorUid") == controller_uid
        and "impersonatedUser" in pod_audit
        and pod_audit["impersonatedUser"] is None
        and pod_audit.get("responseApiVersion") == "v1"
        and pod_audit.get("responseKind") == "Pod"
        and pod_audit.get("responseUid") == pod["uid"]
        and requested <= pod_requested <= pod_create_completed,
        "original Job Pod create audit differs; hold",
    )
    return pod, pod_create_completed


def log_time(entry: Doc) -> datetime:
    value = required_text(entry.get("timestamp"), "PostgreSQL log timestamp")
    require(
        re.fullmatch(r"[0-9-]{10} [0-9:]{8}\.[0-9]{3} UTC", value),
        "expected UTC PostgreSQL jsonlog timestamp; hold",
    )
    return timestamp(value.removesuffix(" UTC") + "+00:00")


def session_insert(
    result: Doc,
    destination: Doc,
    pod: Doc,
    pod_window_start: datetime,
    job_completion_exclusive: datetime,
) -> tuple[int, datetime, datetime]:
    """Join the original Pod socket to PostgreSQL's authorized ledger INSERT."""
    connection = mapping(result.get("connection"), "original Job Pod connection")
    authorized = mapping(result.get("authorized"), "PostgreSQL connection log")
    execute = mapping(result.get("execute"), "PostgreSQL ledger INSERT log")
    session = execute.get("session_id")
    port = connection.get("sourcePort")
    host = required_text(connection.get("sourceAddress"), "Pod connection address")
    message = execute.get("message")
    login = authorized.get("message")
    xid = execute.get("txid")
    if type(xid) is not int or not 3 <= xid < XID_MODULUS:
        raise Refused(
            "original Job PostgreSQL INSERT has no assigned transaction ID; hold"
        )
    opened = timestamp(connection.get("openedAt"))
    closed = timestamp(connection.get("closedAt"))
    authorized_at, insert_logged_at = log_time(authorized), log_time(execute)
    # Each PostgreSQL JSON log timestamp identifies a whole millisecond.
    precision = timedelta(milliseconds=1)
    try:
        source = ip_address(host)
    except ValueError as exc:
        raise Refused(
            "original Job PostgreSQL session has no qualified address; hold"
        ) from exc
    require(
        host == str(source) == pod.get("ip")
        and connection.get("podUid") == pod["uid"]
        and type(port) is int
        and 0 < port < 65536
        and connection.get("destinationAddress") == destination["serverAddress"]
        and connection.get("destinationPort") == destination["tlsPort"]
        and isinstance(session, str)
        and re.fullmatch(r"[0-9a-f]{1,16}\.[0-9a-f]{1,8}", session)
        and authorized.get("session_id") == session
        and all(
            log.get("remote_host") == host
            and type(log.get("remote_port")) is int
            and log["remote_port"] == port
            and log.get("dbname") == destination["database"]
            and log.get("user") == MIGRATOR
            and log.get("error_severity") == "LOG"
            for log in (authorized, execute)
        )
        and isinstance(login, str)
        and TLS_AUTHORIZED_LOG.fullmatch(login)
        and isinstance(message, str)
        and LEDGER_INSERT_LOG.fullmatch(message)
        and pod_window_start <= opened < authorized_at + precision
        and authorized_at <= insert_logged_at < min(closed, job_completion_exclusive),
        "original Job PostgreSQL session or completed ledger INSERT differs; hold",
    )
    mounted_ca = mapping(result.get("mountedCa"), "original Job mounted PostgreSQL CA")
    require(
        mounted_ca.get("podUid") == pod["uid"]
        and mounted_ca.get("path") == POSTGRES_CA_PATH
        and mounted_ca.get("digest") == destination["tlsCaDigest"]
        and pod_window_start
        <= timestamp(mounted_ca.get("observedAt"))
        <= timestamp(mounted_ca.get("containerStartedAt"))
        <= opened
        and timestamp(mounted_ca.get("unchangedThrough")) >= authorized_at + precision,
        "original Job mounted PostgreSQL CA differs from the enrolled trust; hold",
    )
    return xid, authorized_at, insert_logged_at + precision


def snapshot_xmax(snapshot: Doc) -> int:
    bound = required_text(snapshot.get("xmax"), "database transaction snapshot bound")
    require(
        re.fullmatch(r"[1-9][0-9]{0,19}", bound) and int(bound) < 2**64,
        "invalid database transaction snapshot bound; hold",
    )
    return int(bound)


def verify_commit(
    result: Doc, xid: int, completion: datetime, insert_completion_exclusive: datetime
) -> None:
    after = mapping(result.get("after"), "post-run database observation")
    observed_at = timestamp(after.get("observedAt"))
    require(
        observed_at >= insert_completion_exclusive,
        "post-run database observation predates completed ledger INSERT; hold",
    )
    before = snapshot_xmax(result["before"])
    xmax_after = snapshot_xmax(after)
    full_xid = before + (xid - before) % XID_MODULUS
    require(
        observed_at >= completion
        and 0 < xmax_after - before < XID_MODULUS
        and full_xid < xmax_after
        and after.get("transaction") == {"xid": str(full_xid), "status": "committed"},
        "database transaction is outside the observed snapshots or has no proven commit; hold",
    )


def committed_rows(
    result: Doc,
    expected: str,
    xid: int,
    authorized_at: datetime,
    application_time_exclusive: datetime,
) -> list[Doc]:
    """Compare the original transaction's rows to the reviewed migration inventory."""
    rows = objects(result.get("rows"), "committed migration ledger")
    versions = []
    for row in rows:
        version, checksum = row.get("version"), row.get("sha256")
        require(
            set(row) == {"version", "sha256", "applied_at", "xmin"}
            and isinstance(version, str)
            and re.fullmatch(r"[0-9][a-zA-Z0-9_.-]*\.sql", version)
            and isinstance(checksum, str)
            and re.fullmatch(r"[a-f0-9]{64}", checksum)
            and authorized_at
            <= timestamp(row.get("applied_at"))
            < application_time_exclusive,
            "migration ledger differs or falls outside the original PostgreSQL session; hold",
        )
        require(
            type(row["xmin"]) is int and row["xmin"] == xid,
            "migration ledger was written by a different PostgreSQL transaction; hold",
        )
        versions.append({"version": version, "sha256": checksum})
    require(
        rows
        and len({row["version"] for row in rows}) == len(rows)
        and digest_of(versions) == expected,
        "migration ledger does not match the reviewed versions and checksums; hold",
    )
    return [
        {
            "version": row["version"],
            "sha256": row["sha256"],
            "applied_at": row["applied_at"],
        }
        for row in rows
    ]


def verify_result(
    enrollment: Path,
    scope: Doc,
    live: Doc,
    destination_enrollment: Doc,
    observation: Path,
) -> list[Doc]:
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
    pod, pod_create_completed = original_pod(
        result, scope, live, start, destination_enrollment["jobControllerUid"]
    )
    xid, authorized_at, insert_completion_exclusive = session_insert(
        result,
        destination,
        pod,
        max(start, pod_create_completed),
        job_completion_exclusive,
    )
    verify_commit(result, xid, completion, insert_completion_exclusive)
    return committed_rows(
        result,
        scope["ledger-digest"],
        xid,
        authorized_at,
        min(insert_completion_exclusive, job_completion_exclusive),
    )
