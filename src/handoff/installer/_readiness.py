"""Bind the two original Argo operations to current workloads and PostgreSQL."""

from pathlib import Path
import json
import re
import time
from datetime import datetime

from handoff._migration_job import retained_job
from handoff._migration_result import read_destination_enrollment
from handoff._root_create import valid_uid
from handoff._root_preview import Doc, Target, byte_digest
from handoff._root_sync_policy import TRACKING
from handoff._validation import mapping, required_text
from handoff.canonical_json import encode, parse_json
from handoff.delivery.checkout import ApprovedCheckout
from handoff.errors import Code, Refused
from ._checks import access
from ._handoff import foundation_graph, retain
from ._postgres import Database

APPS = ("postgres", "seaweedfs")
NS = "perf-platform"
REMEDY = (
    "Operations: reconcile the original foundation sync attempt with Infrastructure"
)
PREFIX = "perfeng-checkout-439-"


def sync_attempt(grant: Doc, name: str) -> str:
    """Require a separately approved identity for each child, before either write."""
    attempts = grant.get("syncAttempts", {})
    access(
        isinstance(attempts, dict)
        and set(attempts) == {PREFIX + child for child in APPS}
        and all(
            isinstance(value, str)
            and re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                value,
            )
            for value in attempts.values()
        )
        and len(set(attempts.values())) == len(APPS),
        REMEDY,
    )
    return str(attempts[name])


def sync_patch(uid: str, version: str, revision: str, attempt: str) -> bytes:
    return encode(
        [
            {"op": "test", "path": "/metadata/uid", "value": uid},
            {"op": "test", "path": "/metadata/resourceVersion", "value": version},
            {
                "op": "add",
                "path": "/operation",
                "value": {
                    "initiatedBy": {
                        "username": "system:serviceaccount:argocd:foundation-sync"
                    },
                    "info": [{"name": "foundation-attempt", "value": attempt}],
                    "sync": {"revision": revision},
                },
            },
        ]
    )


def _retained_operation(session: Path, live: Doc, revision: str, attempt: str) -> Doc:
    meta = live["metadata"]
    marker = session / "foundations" / (meta["name"] + ".attempt")
    access(marker.is_file() and not marker.is_symlink(), REMEDY)
    raw = marker.read_bytes()
    # JSON Patch is an array. Accept only the exact canonical request bytes.
    try:
        patch = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise Refused(REMEDY, code=Code.ACCESS) from exc
    access(
        isinstance(patch, list) and len(patch) == 3 and isinstance(patch[1], dict),
        REMEDY,
    )
    version = patch[1].get("value")
    access(
        isinstance(version, str)
        and version
        and raw == sync_patch(meta["uid"], version, revision, attempt),
        REMEDY,
    )
    operation: Doc = patch[2]["value"]
    return operation


def completed(
    session: Path, live: Doc, revision: str, attempt: str, *, progressing: bool = False
) -> Doc:
    """Match the original request and the first Argo deployment on this child."""
    expected = _retained_operation(session, live, revision, attempt)
    status = mapping(live.get("status"), "Application status")
    state = status.get("operationState")
    history = status.get("history")
    if not (
        isinstance(state, dict)
        and isinstance(history, list)
        and len(history) == 1
        and isinstance(history[0], dict)
    ):
        raise Refused(REMEDY, code=Code.ACCESS)
    entry = history[0]
    # Argo serializes its empty retry policy even when omitted on submission.
    access(state.get("operation") in (expected, dict(expected, retry={})), REMEDY)
    started = state.get("startedAt")
    if not isinstance(started, str):
        raise Refused(REMEDY, code=Code.ACCESS)
    try:
        access(datetime.fromisoformat(started).utcoffset() is not None, REMEDY)
    except ValueError as exc:
        raise Refused(REMEDY, code=Code.ACCESS) from exc
    access(
        not live.get("operation")
        and mapping(status.get("sync"), "Application sync").get("status") == "Synced"
        and status["sync"].get("revision") == revision
        and mapping(status.get("health"), "Application health").get("status")
        == ("Progressing" if progressing else "Healthy")
        and state.get("phase") == "Succeeded"
        and mapping(state.get("syncResult"), "sync result").get("revision") == revision
        and type(entry.get("id")) is int
        and entry["id"] == 0
        and entry.get("revision") == revision
        and entry.get("deployStartedAt") == started,
        REMEDY,
    )
    return dict(attempt=attempt, startedAt=started, historyId=entry["id"])


class Wait:
    """One shared allowance for both Applications and both rollouts."""

    def __init__(self) -> None:
        self.remaining = 6
        self.workloads: dict[str, str] = {}
        self.starts: dict[str, str] = {}

    def track(self, live: Doc) -> None:
        name = live["metadata"]["name"]
        started = live["status"].get("operationState", {}).get("startedAt")
        if started is not None:
            access(
                isinstance(started, str)
                and self.starts.setdefault(name, started) == started,
                REMEDY,
            )

    def pause(self) -> None:
        access(
            self.remaining > 0,
            "Infrastructure: foundation wait budget exhausted. Inspect original attempts and rollouts without resubmitting",
        )
        self.remaining -= 1
        time.sleep(2)


def pending(session: Path, live: Doc, revision: str, attempt: str) -> bool:
    """Only an identifiable in-flight first operation can justify another read."""
    status = live["status"]
    if not live.get("operation"):
        if status.get("health", {}).get("status") != "Progressing":
            return False
        completed(session, live, revision, attempt, progressing=True)
        return True
    expected = _retained_operation(session, live, revision, attempt)
    state = status.get("operationState", {})
    allowed = (expected, dict(expected, retry={}))
    access(
        live["operation"] in allowed
        and status["sync"].get("revision") == revision
        and status["sync"]["status"] in ("Synced", "OutOfSync")
        and status.get("health", {}).get("status")
        in (None, "Missing", "Progressing", "Healthy")
        and not status.get("history")
        and (
            state == {}
            or (state.get("phase") == "Running" and state.get("operation") in allowed)
        ),
        REMEDY,
    )
    return True


class _Rolling(Exception):
    """Retry the full independent observation only for a valid incomplete rollout."""


def _workload(target: Target, name: str, app: str, wait: Wait | None) -> str:
    obj = parse_json(target.kubectl("-n", NS, "get", "statefulset", name, "-o", "json"))
    meta = mapping(obj.get("metadata"), "StatefulSet metadata")
    status = mapping(obj.get("status"), "StatefulSet status")
    replicas = mapping(obj.get("spec"), "StatefulSet spec").get("replicas")
    access(
        obj.get("kind") == "StatefulSet"
        and obj.get("apiVersion") == "apps/v1"
        and meta.get("name") == name
        and meta.get("namespace") == NS
        and valid_uid(meta.get("uid"))
        and not meta.get("deletionTimestamp")
        and mapping(meta.get("annotations"), "StatefulSet annotations").get(TRACKING)
        == f"{app}:apps/StatefulSet:{NS}/{name}",
        "Infrastructure: reconcile the original StatefulSet ownership",
    )
    ready = status.get("readyReplicas", 0)
    remedy = "Infrastructure: restore the enrolled Ready foundations"
    access(
        type(meta.get("generation")) is int
        and type(status.get("observedGeneration")) is int
        and 0 <= status["observedGeneration"] <= meta["generation"]
        and meta["generation"] > 0
        and type(replicas) is int
        and replicas > 0
        and type(ready) is int
        and 0 <= ready <= replicas
        and required_text(status.get("currentRevision"), "current revision")
        and required_text(status.get("updateRevision"), "update revision"),
        remedy,
    )
    if wait is not None:
        access(wait.workloads.setdefault(name, meta["uid"]) == meta["uid"], remedy)
    if (
        status["observedGeneration"] != meta["generation"]
        or ready != replicas
        or status["currentRevision"] != status["updateRevision"]
    ):
        access(wait is not None, remedy)
        raise _Rolling
    return str(meta["uid"])


def forward_port(grant: Doc) -> int:
    port = grant.get("forwardPort")
    if type(port) is not int or not 0 < port < 65536:
        raise Refused(
            "Database: restore the enrolled loopback forward", code=Code.ACCESS
        )
    return port


def observe(
    session: Path,
    checked: ApprovedCheckout,
    target: Target,
    grant: Doc,
    wait: Wait | None = None,
) -> Doc:
    digest = grant["descriptor"]
    graph = foundation_graph(session, checked, target, digest)
    apps = {}
    sets = {}
    for name in APPS:
        app = PREFIX + name
        (desired,) = [
            doc
            for raw in checked.enrollment.values()
            if (doc := parse_json(raw))["metadata"]["name"] == app
            and doc["kind"] == "Application"
        ]
        revision = required_text(
            desired["spec"]["source"]["targetRevision"], "approved revision"
        )
        live = target.get("Application", app) or {}
        uid = required_text(
            mapping(live.get("metadata"), "Application metadata").get("uid"),
            "Application UID",
        )
        access(
            live["metadata"]["name"] == app
            and uid == mapping(grant.get("applications"), "Application UIDs").get(app)
            and {"kind": "Application", "name": app, "uid": uid} in graph["members"]
            and live.get("spec") == desired["spec"]
            and not live["metadata"].get("deletionTimestamp"),
            "Infrastructure: reconcile the original foundation Application",
        )
        proof = completed(session, live, revision, sync_attempt(grant, app))
        if wait is not None:
            wait.track(live)
        apps[app] = dict(uid=uid, revision=revision, **proof)
        sets[name] = _workload(target, name, app, wait)
    job, _ = retained_job(checked)
    destination = read_destination_enrollment(session / "enrollment", target.uid, job)[
        "destination"
    ]
    Database(
        destination, session / "database", forward_port(grant)
    ).verify_destination()
    return dict(
        descriptor=digest,
        targetUid=target.uid,
        rootUid=graph["rootUid"],
        applications=apps,
        statefulSets=sets,
        destination=destination,
        ready=True,
    )


def checkpoint(
    session: Path, checked: ApprovedCheckout, target: Target, grant: Doc, wait: Wait
) -> Doc:
    while True:
        try:
            report = observe(session, checked, target, grant, wait)
            break
        except _Rolling:
            wait.pause()
    path = session / "foundations/readiness.json"
    retain(path, report)
    return dict(readiness=report, readinessDigest=byte_digest(encode(report) + b"\n"))


def revalidate(
    session: Path, checked: ApprovedCheckout, target: Target, grant: Doc
) -> None:
    path = session / "foundations/readiness.json"
    remedy = "Operations: reconcile the original foundation readiness and approval"
    access(path.is_file() and not path.is_symlink(), remedy)
    raw = path.read_bytes()
    access(byte_digest(raw) == grant.get("readinessDigest"), remedy)
    foundation = parse_json((session / "enrollment/foundations.json").read_bytes())
    access(
        all(
            foundation[k] == grant[k]
            for k in ("descriptor", "targetUid", "forwardPort")
        ),
        remedy,
    )
    current = observe(session, checked, target, foundation)
    access(
        encode(current) + b"\n" == raw
        and current["destination"] == grant["destination"],
        remedy,
    )
