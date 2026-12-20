"""Validate independent evidence for a held migration recovery."""

from datetime import datetime, timedelta
from ipaddress import ip_address
import re
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from ._migration_job import ACTOR, NAME, NAMESPACE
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
        # fromisoformat discards digits after microseconds for both ISO separators.
        require(
            not re.search(r"[.,][0-9]{6}0*[1-9]", value),
            "migration timestamp exceeds microsecond precision; hold",
        )
        try:
            result = datetime.fromisoformat(value)
            if result.utcoffset() is not None:
                return result
        except ValueError as exc:
            raise Refused("migration result has an invalid timestamp; hold") from exc
    raise Refused("migration result has no qualified timestamp; hold")


def _completed(conditions: list[Doc]) -> bool:
    """Require one unambiguous completion and no conflicting controller state."""
    states: dict[str, str] = {}
    for condition in conditions:
        kind, state = condition.get("type"), condition.get("status")
        if (
            not isinstance(kind, str)
            or not kind
            or kind != kind.strip()
            or kind in states
            or state not in ("True", "False", "Unknown")
        ):
            return False
        states[kind] = state
    return (
        states.get("Complete") == "True"
        and states.get("SuccessCriteriaMet", "True") == "True"
        and all(
            states.get(kind, "False") == "False"
            for kind in ("Failed", "FailureTarget", "Suspended")
        )
    )


def _job_time(status: Doc, field: str) -> datetime:
    # Only Job status gets a one-second allowance. A fractional value would
    # move its exclusive bound into the following second.
    value = status.get(field)
    require(
        isinstance(value, str)
        and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
            r"(?:[.,]0+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
            value,
        ),
        f"migration Job {field} must record whole seconds with a timezone; hold",
    )
    return timestamp(value)


def job_window(live: Doc) -> tuple[datetime, datetime]:
    """Return the successful Job's whole-second Kubernetes timestamps."""
    status = mapping(live.get("status"), "migration Job status")
    conditions = objects(status.get("conditions"), "migration Job conditions")
    require(
        type(status.get("succeeded")) is int
        and status["succeeded"] == 1
        and _completed(conditions),
        "migration Job has no verified successful completion; hold",
    )
    for field in ("active", "terminating", "failed"):
        count = status.get(field, 0)
        require(
            type(count) is int and count == 0,
            f"completed migration Job status.{field} must be absent or integer zero; hold",
        )
    pending = mapping(
        status.get("uncountedTerminatedPods", {}),
        "migration Job status.uncountedTerminatedPods",
    )
    require(
        all(
            kind in ("succeeded", "failed") and uids == []
            for kind, uids in pending.items()
        ),
        "migration Job status.uncountedTerminatedPods must contain only empty Pod UID lists; hold",
    )
    start, end = (
        _job_time(status, "startTime"),
        _job_time(status, "completionTime"),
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


def _snapshot_identity(snapshot: Doc, destination: Doc, phase: str) -> None:
    server = destination["serverAddress"]
    # PostgreSQL inet output may include the full host prefix.
    host = f"{server}/{ip_address(server).max_prefixlen}"
    require(
        snapshot.get("systemIdentifier") == destination["systemIdentifier"]
        and type(snapshot.get("databaseOid")) is int
        and snapshot["databaseOid"] == destination["databaseOid"]
        and snapshot.get("db") == destination["database"]
        and snapshot.get("serverAddress") in (server, host)
        and snapshot.get("ssl") is True
        and snapshot.get("readOnly") == "on",
        f"{phase} snapshot differs from enrolled PostgreSQL identity or read-only TLS session; hold",
    )


def _committed_xid(result: Doc) -> int:
    """Check internal PostgreSQL consistency without assigning a writer."""
    before = mapping(result.get("before"), "pre-run transaction snapshot")
    after = mapping(result.get("after"), "post-run transaction snapshot")
    _snapshot_identity(before, result["destination"], "pre-run")
    _snapshot_identity(after, result["destination"], "post-run")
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


def _exclusive_end(value: datetime, precision: timedelta) -> datetime:
    try:
        return value + precision
    except OverflowError as exc:
        raise Refused(
            "Job or PostgreSQL timestamp outside supported range; hold"
        ) from exc


def _log_time(entry: Doc) -> datetime:
    value = required_text(entry.get("timestamp"), "PostgreSQL log time")
    require(
        re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} UTC",
            value,
        ),
        "expected UTC PostgreSQL log time with millisecond precision; hold",
    )
    return timestamp(value.removesuffix(" UTC") + "+00:00")


def _session_identity(entry: Doc) -> tuple[str, str, int]:
    session = required_text(entry.get("session_id"), "PostgreSQL session ID")
    host = required_text(entry.get("remote_host"), "PostgreSQL client address")
    port = entry.get("remote_port")
    try:
        address = ip_address(host)
    except ValueError as exc:
        raise Refused("invalid PostgreSQL session address; hold") from exc
    if type(port) is not int or not 0 < port < 65536:
        raise Refused("invalid PostgreSQL session port; hold")
    require(
        re.fullmatch(r"[0-9a-f]{1,16}\.[0-9a-f]{1,8}", session)
        and str(address) == host
        and entry.get("user") == MIGRATOR
        and entry.get("dbname") == "perfeng"
        and entry.get("error_severity") == "LOG",
        "PostgreSQL session identity differs; hold",
    )
    return session, host, port


def _session_window(result: Doc) -> tuple[datetime, datetime]:
    """Check the two signed server records without attributing the session to a Pod."""
    login = mapping(result.get("authorized"), "PostgreSQL TLS authorization")
    insert = mapping(result.get("execute"), "PostgreSQL ledger INSERT")
    first, last = login.get("line_num"), insert.get("line_num")
    require(
        _session_identity(login) == _session_identity(insert)
        and type(first) is int
        and type(last) is int
        and 0 < first < last,
        "PostgreSQL session or log order differs; hold",
    )
    require(
        re.fullmatch(
            r"connection authorized: user=perfeng_migration database=perfeng"
            r"(?: application_name=perfeng-checkout-439-migration)?"
            r" SSL enabled \(protocol=TLSv1\.[23], cipher=[A-Z0-9_-]+, bits=[0-9]+\)",
            required_text(login.get("message"), "PostgreSQL TLS authorization"),
        )
        and re.fullmatch(
            r"duration: [0-9]+\.[0-9]{3} ms  execute (?:[a-zA-Z0-9_]+|<unnamed>): "
            r"INSERT INTO perfeng_control\.schema_migrations\(version,sha256\) VALUES \(\$1,\$2\)",
            required_text(insert.get("message"), "PostgreSQL ledger INSERT"),
        ),
        "PostgreSQL TLS authorization or completed ledger INSERT differs; hold",
    )
    start, end = _log_time(login), _log_time(insert)
    require(
        timestamp(result["before"].get("observedAt")) <= start <= end,
        "PostgreSQL session timestamps are out of order; hold",
    )
    return start, end


def review_rows(
    result: Doc, expected: str, xid: int, lower: datetime, upper: datetime
) -> None:
    """Check all rows within the intersection of Job, session and socket times."""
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
            and type(row["xmin"]) is int
            and lower <= timestamp(row.get("applied_at")) < upper,
            "migration ledger differs or falls outside the Job, socket or PostgreSQL session window; hold",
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


def _review_create_audit(
    result: Doc, scope: Doc, live: Doc, start: datetime
) -> datetime:
    """Compare the signed CREATE projection with the already verified Job and scope."""
    audit = mapping(result.get("audit"), "original Job audit")
    path = f"/apis/batch/v1/namespaces/{NAMESPACE}/jobs"
    try:
        requested = timestamp(audit.get("requestReceivedTimestamp"))
        responded = timestamp(audit.get("stageTimestamp"))
    except Refused as exc:
        raise Refused(
            f"original Job audit timestamps unavailable or invalid; {exc}"
        ) from exc
    require(
        valid_uid(audit.get("auditID"))
        and audit.get("requestURI") in (path, path + "?timeout=20s")
        and timestamp(result["before"]["observedAt"]) < requested <= responded
        and requested < _exclusive_end(start, timedelta(seconds=1)),
        "original Job audit identity, route or timing differs; hold",
    )
    # Compare the complete projection, including the JSON type of the HTTP code.
    expected = {
        "auditID": audit["auditID"],
        "requestURI": audit["requestURI"],
        "requestReceivedTimestamp": audit["requestReceivedTimestamp"],
        "stageTimestamp": audit["stageTimestamp"],
        "stage": "ResponseComplete",
        "verb": "create",
        "code": 201,
        "username": ACTOR,
        "creatorUid": live["metadata"]["ownerReferences"][0]["uid"],
        "attempt": scope["attempt"],
        "requestDigest": scope["requestDigest"],
    }
    require(
        encode(audit) == encode(expected),
        "original Job audit differs from the approved creator, attempt or request; hold",
    )
    return requested


def _review_pod(
    result: Doc,
    controller_uid: str,
    job_requested: datetime,
    completion_exclusive: datetime,
) -> datetime:
    """Check the owner and return the signed Pod CREATE completion time."""
    pod = mapping(result.get("pod"), "original Job Pod observation")
    owner = {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "name": NAME,
        "uid": result["jobUid"],
        "controller": True,
        "blockOwnerDeletion": True,
    }
    require(
        valid_uid(pod.get("uid"))
        and pod["uid"] != result["jobUid"]
        and pod.get("namespace") == NAMESPACE
        and encode(pod.get("controller")) == encode(owner),
        "original Job Pod ownership evidence differs; hold",
    )
    audit = mapping(pod.get("createAudit"), "original Job Pod create audit")
    try:
        requested = timestamp(audit.get("requestReceivedTimestamp"))
        responded = timestamp(audit.get("stageTimestamp"))
    except Refused as exc:
        raise Refused(
            f"original Job Pod create audit timestamps invalid; {exc}"
        ) from exc
    # The Job controller can see the persisted Job before its CREATE response.
    require(
        valid_uid(audit.get("auditID"))
        and audit["auditID"] != result["audit"]["auditID"]
        and job_requested <= requested <= responded < completion_exclusive,
        "original Job Pod create audit identity or timing differs; hold",
    )
    expected = {
        "apiVersion": "audit.k8s.io/v1",
        "kind": "Event",
        "auditID": audit["auditID"],
        "level": "RequestResponse",
        "stage": "ResponseComplete",
        "verb": "create",
        "code": 201,
        "requestURI": f"/api/v1/namespaces/{NAMESPACE}/pods",
        "username": "system:serviceaccount:kube-system:job-controller",
        "creatorUid": controller_uid,
        "impersonatedUser": None,
        "requestReceivedTimestamp": audit["requestReceivedTimestamp"],
        "stageTimestamp": audit["stageTimestamp"],
        "responseApiVersion": "v1",
        "responseKind": "Pod",
        "responseUid": pod["uid"],
    }
    require(
        encode(audit) == encode(expected),
        "original Job Pod create audit differs from the enrolled controller or Pod; hold",
    )
    return responded


def _review_mounted_ca(
    result: Doc,
    expected_digest: str,
    earliest_measurement: datetime,
    authorized: datetime,
) -> datetime:
    """Check CA continuity through TLS authorization and return the socket opening."""
    label = "original Job mounted PostgreSQL CA"
    mount = mapping(result.get("mountedCa"), label)
    connection = mapping(result.get("connection"), f"{label} connection")
    require(
        mount.get("podUid") == result["pod"]["uid"] == connection.get("podUid")
        and mount.get("path") == POSTGRES_CA_PATH
        and mount.get("digest") == expected_digest,
        f"{label} differs from the original Pod or enrolled trust; hold",
    )
    try:
        observed = timestamp(mount.get("observedAt"))
        started = timestamp(mount.get("containerStartedAt"))
        opened = timestamp(connection.get("openedAt"))
        through = timestamp(mount.get("unchangedThrough"))
    except Refused as exc:
        raise Refused(
            f"{label} or socket timestamps unavailable or invalid; {exc}"
        ) from exc
    authorization_end = _exclusive_end(authorized, timedelta(milliseconds=1))
    require(
        earliest_measurement
        <= observed
        <= started
        <= opened
        < authorization_end
        <= through,
        f"{label} timing or continuity differs; hold",
    )
    return opened


def _review_socket(
    result: Doc,
    opened: datetime,
    inserted: datetime,
    completion_exclusive: datetime,
    after: datetime,
) -> datetime:
    """Check the signed endpoints and bound the last INSERT by socket closure."""
    destination = result["destination"]
    connection = result["connection"]
    login = result["authorized"]
    # Both server records already agree on a canonical client IP and integer port.
    require(
        result["pod"].get("ip")
        == connection.get("sourceAddress")
        == login["remote_host"]
        and type(connection.get("sourcePort")) is int
        and connection["sourcePort"] == login["remote_port"]
        and connection.get("destinationAddress") == destination["serverAddress"]
        and type(connection.get("destinationPort")) is int
        and connection["destinationPort"] == destination["tlsPort"],
        "PostgreSQL socket differs from the Pod, server session or enrolled destination; hold",
    )
    try:
        closed = timestamp(connection.get("closedAt"))
    except Refused as exc:
        raise Refused(
            f"PostgreSQL socket closure unavailable or invalid; {exc}"
        ) from exc
    # The log time is truncated. Closure can occur later in that same millisecond.
    end = _exclusive_end(inserted, timedelta(milliseconds=1))
    require(
        after >= end,
        "post-run database observation predates completed ledger INSERT; hold",
    )
    require(
        max(opened, inserted) < closed <= after and inserted < completion_exclusive,
        "PostgreSQL socket or INSERT timing differs from the Job or post-run snapshot; hold",
    )
    return min(closed, end)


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
    job_completion_exclusive = _exclusive_end(completion, timedelta(seconds=1))
    xid = _committed_xid(result)
    after = timestamp(result["after"].get("observedAt"))
    # A snapshot in the completion second can follow success. An earlier one cannot.
    require(
        after >= completion,
        "post-run database observation predates Job completion; hold",
    )
    authorized, inserted = _session_window(result)
    job_requested = _review_create_audit(result, scope, live, start)
    pod_created = _review_pod(
        result,
        destination_enrollment["jobControllerUid"],
        job_requested,
        job_completion_exclusive,
    )
    opened = _review_mounted_ca(
        result, destination["tlsCaDigest"], max(start, pod_created), authorized
    )
    upper = _review_socket(result, opened, inserted, job_completion_exclusive, after)
    review_rows(
        result,
        scope["ledger-digest"],
        xid,
        max(start, authorized, opened),
        min(job_completion_exclusive, upper),
    )
    return result
