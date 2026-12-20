"""Exercise the pending ledger attribution rule on synthetic records only."""

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
import json
import re
from typing import Any

from migration_wire import NAME, NS, OWNER

Doc = dict[str, Any]
ACTOR = f"system:serviceaccount:{NS}:{OWNER}"


class AttributionRefused(ValueError):
    """The synthetic sources fail the proposed transaction correlation."""


def require(condition: object, reason: str) -> None:
    if not condition:
        raise AttributionRefused(reason)


def mapping(value: object, field: str) -> Doc:
    if not isinstance(value, dict):
        raise AttributionRefused(f"expected object for {field}")
    return value


def required_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise AttributionRefused(f"expected a value for {field}")
    return value


def valid_uid(value: object) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[a-z0-9-]{1,128}", value))


def defaulted_audit_request(approved: Doc) -> Doc:
    """Model the v1.35 decoded request before Job UID, selector and labels exist."""
    request = deepcopy(approved)
    request.setdefault("status", {})
    spec = request["spec"]
    for field, value in {
        "parallelism": 1,
        "completions": 1,
        "completionMode": "NonIndexed",
        "manualSelector": False,
        "suspend": False,
        "podReplacementPolicy": "TerminatingOrFailed",
    }.items():
        spec.setdefault(field, value)
    pod = spec["template"]["spec"]
    for field, value in {
        "terminationGracePeriodSeconds": 30,
        "schedulerName": "default-scheduler",
        "dnsPolicy": "ClusterFirst",
        "serviceAccount": pod["serviceAccountName"],
    }.items():
        pod.setdefault(field, value)
    for container in pod["containers"]:
        container.setdefault("terminationMessagePath", "/dev/termination-log")
        container.setdefault("terminationMessagePolicy", "File")
    for volume in pod["volumes"]:
        if "configMap" in volume:
            volume["configMap"].setdefault("defaultMode", 420)
    return request


def approved_create_uri(uri: object, namespace: str) -> bool:
    """Accept the bare collection or the qualification writer's bounded request."""
    path = f"/apis/batch/v1/namespaces/{namespace}/jobs"
    return uri in (path, path + "?timeout=20s")


def job_audit_observation(event: Doc, preview: Doc) -> tuple[str, Doc]:
    """Project the decoded RequestResponse Job CREATE into DBA evidence."""
    body = preview["requestBody"]
    approved = json.loads(body)
    request = mapping(event.get("requestObject"), "Job audit request")
    response = mapping(event.get("responseObject"), "Job audit response")
    metadata = mapping(response.get("metadata"), "Job audit response metadata")
    user = mapping(event.get("user"), "Job audit user")
    code = mapping(event.get("responseStatus"), "Job audit response status").get("code")
    request_digest = "sha256:" + sha256(body.encode()).hexdigest()
    attempt = approved["metadata"]["annotations"]["perfeng.io/attempt"]
    uid = metadata.get("uid")
    require(
        event.get("apiVersion") == "audit.k8s.io/v1"
        and event.get("kind") == "Event"
        and event.get("level") == "RequestResponse"
        and event.get("stage") == "ResponseComplete"
        and event.get("verb") == "create"
        and approved_create_uri(event.get("requestURI"), NS)
        and "impersonatedUser" not in event
        and user.get("username") == ACTOR
        and user.get("uid") == approved["metadata"]["ownerReferences"][0]["uid"]
        and type(code) is int
        and code == 201
        and json.dumps(request, sort_keys=True)
        == json.dumps(defaulted_audit_request(approved), sort_keys=True)
        and request_digest == preview["requestDigest"]
        and attempt == preview["attempt"]
        and response.get("apiVersion") == "batch/v1"
        and response.get("kind") == "Job"
        and metadata.get("name") == preview["job"]
        and metadata.get("namespace") == preview["namespace"]
        and valid_uid(uid),
        "Job audit is not the successful CREATE response for the reviewed request; hold",
    )
    return uid, {
        **{
            key: event[key]
            for key in (
                "auditID",
                "stage",
                "verb",
                "requestURI",
                "requestReceivedTimestamp",
                "stageTimestamp",
            )
        },
        "code": code,
        "username": user["username"],
        "creatorUid": user["uid"],
        "attempt": attempt,
        "requestDigest": request_digest,
    }


def timestamp(value: object) -> datetime:
    """Require a timezone-qualified timestamp from PostgreSQL or Kubernetes."""
    if isinstance(value, str):
        require(
            all(
                not digits[6:].strip("0")
                for digits in re.findall(r"[.,]([0-9]+)", value)
            ),
            "migration timestamp exceeds microsecond precision; hold",
        )
        try:
            result = datetime.fromisoformat(value)
            if result.utcoffset() is not None:
                return result
        except ValueError as exc:
            raise AttributionRefused(
                "migration result has an invalid timestamp; hold"
            ) from exc
    raise AttributionRefused("migration result has no qualified timestamp; hold")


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


def _next_job_second(value: datetime) -> datetime:
    try:
        return value + timedelta(seconds=1)
    except OverflowError as exc:
        raise AttributionRefused(
            "recorded Job time outside supported range; hold"
        ) from exc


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
        and approved_create_uri(audit.get("requestURI"), scope["namespace"])
        and audit.get("username") == ACTOR
        and audit.get("creatorUid") == job["metadata"]["ownerReferences"][0]["uid"]
        and audit.get("attempt") == scope["attempt"]
        and audit.get("requestDigest") == scope["requestDigest"]
        and timestamp(before.get("observedAt"))
        < requested
        <= timestamp(audit.get("stageTimestamp"))
        and requested < _next_job_second(start)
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


@dataclass(frozen=True)
class _Session:
    xid: int
    opened: datetime
    closed: datetime
    authorized: datetime
    insert_end: datetime


def session_insert(
    result: Doc,
    destination: Doc,
    pod: Doc,
    pod_window_start: datetime,
    job_completion_exclusive: datetime,
) -> _Session:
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
        raise AttributionRefused(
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
        raise AttributionRefused(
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
    return _Session(
        xid=xid,
        opened=opened,
        closed=closed,
        authorized=authorized_at,
        insert_end=insert_logged_at + precision,
    )


def snapshot_xmax(snapshot: Doc) -> int:
    bound = required_text(snapshot.get("xmax"), "database transaction snapshot bound")
    require(
        re.fullmatch(r"[1-9][0-9]{0,19}", bound) and int(bound) < 2**64,
        "invalid database transaction snapshot bound; hold",
    )
    return int(bound)


def verify_commit(result: Doc, session: _Session, completion: datetime) -> None:
    after = mapping(result.get("after"), "post-run database observation")
    observed_at = timestamp(after.get("observedAt"))
    require(
        observed_at >= session.insert_end,
        "post-run database observation predates completed ledger INSERT; hold",
    )
    require(
        observed_at >= session.closed,
        "post-run database observation predates socket closure; hold",
    )
    before = snapshot_xmax(result["before"])
    xmax_after = snapshot_xmax(after)
    full_xid = before + (session.xid - before) % XID_MODULUS
    require(
        observed_at >= completion
        and 0 < xmax_after - before < XID_MODULUS
        and full_xid < xmax_after
        and after.get("transaction") == {"xid": str(full_xid), "status": "committed"},
        "database transaction is outside the observed snapshots or has no proven commit; hold",
    )


def _completed_status(live: Doc) -> Doc:
    """Require one success and settled Pod counts before attributing any rows."""
    status = mapping(live.get("status"), "recorded Job status")
    for field, expected in (
        ("succeeded", 1),
        ("active", 0),
        ("terminating", 0),
        ("failed", 0),
    ):
        count = status.get(field, 0)
        require(
            type(count) is int and count == expected,
            f"recorded Job status.{field} contradicts completion; hold",
        )
    pending = mapping(
        status.get("uncountedTerminatedPods", {}),
        "recorded Job status.uncountedTerminatedPods",
    )
    require(
        pending.keys() <= {"succeeded", "failed"}
        and all(isinstance(uids, list) and not uids for uids in pending.values()),
        "recorded Job status.uncountedTerminatedPods has pending UIDs or malformed lists; hold",
    )
    conditions = status.get("conditions")
    require(isinstance(conditions, list), "missing recorded Job conditions; hold")
    seen = set()
    for entry in conditions:
        condition = mapping(entry, "recorded Job condition")
        kind = required_text(condition.get("type"), "recorded Job condition type")
        state = condition.get("status")
        require(
            kind == kind.strip()
            and kind not in seen
            and state in ("True", "False", "Unknown"),
            "invalid or duplicate recorded Job condition; hold",
        )
        seen.add(kind)
        if kind in ("Complete", "SuccessCriteriaMet"):
            require(state == "True", "unconfirmed Job success condition; hold")
        elif kind in ("Failed", "FailureTarget", "Suspended"):
            require(state == "False", "conflicting recorded Job condition; hold")
    require("Complete" in seen, "missing Complete condition; hold")
    return status


def _job_second(status: Doc, field: str) -> datetime:
    """Check the recorded precision before applying either one-second allowance."""
    value = status.get(field)
    require(
        isinstance(value, str)
        and re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:[.,]0+)?"
            r"(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)",
            value,
            re.ASCII,
        ),
        f"recorded Job {field} must have whole seconds and a timezone; hold",
    )
    return timestamp(value)


def attribute_recorded_effect(
    result: Doc, scope: Doc, live: Doc, enrollment: Doc
) -> list[Doc]:
    """Correlate synthetic observations after the installed readback holds its verdict."""
    status = _completed_status(live)
    start = _job_second(status, "startTime")
    completion = _job_second(status, "completionTime")
    require(start <= completion, "recorded Job timestamps are out of order; hold")
    completion_exclusive = _next_job_second(completion)
    pod, pod_created = original_pod(
        result, scope, live, start, enrollment["jobControllerUid"]
    )
    session = session_insert(
        result,
        enrollment["destination"],
        pod,
        max(start, pod_created),
        completion_exclusive,
    )
    verify_commit(result, session, completion)
    lower = max(session.opened, session.authorized)
    upper = min(session.closed, session.insert_end, completion_exclusive)
    rows = result["rows"]
    for row in rows:
        require(
            lower <= timestamp(row["applied_at"]) < upper,
            "migration ledger differs or falls outside the original PostgreSQL session; hold",
        )
        require(
            type(row["xmin"]) is int and row["xmin"] == session.xid,
            "migration ledger was written by a different PostgreSQL transaction; hold",
        )
    return [
        {field: row[field] for field in ("version", "sha256", "applied_at")}
        for row in rows
    ]
