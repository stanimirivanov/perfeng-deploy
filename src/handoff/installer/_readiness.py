"""Bind the two original Argo operations to current workloads and PostgreSQL."""

from pathlib import Path

from handoff._migration_job import retained_job
from handoff._migration_result import read_destination_enrollment
from handoff._root_create import valid_uid
from handoff._root_preview import Doc, Target, byte_digest
from handoff._root_sync_policy import TRACKING
from handoff._validation import required_text
from handoff.canonical_json import encode, parse_json
from handoff.delivery.checkout import ApprovedCheckout
from ._checks import access
from ._handoff import foundation_graph, retain
from ._postgres import Database

APPS = ("postgres", "seaweedfs")
NS = "perf-platform"


def completed(live: Doc, revision: str) -> None:
    status = live["status"]
    state = status["operationState"]
    operation = state["operation"]
    access(
        not live.get("operation")
        and status["sync"]["status"] == "Synced"
        and status["sync"]["revision"] == revision
        and status["health"]["status"] == "Healthy"
        and state["phase"] == "Succeeded"
        and state["syncResult"]["revision"] == revision
        and operation["initiatedBy"]["username"]
        == "system:serviceaccount:argocd:foundation-sync"
        and operation["sync"]["revision"] == revision,
        "Operations: verify the original foundation sync",
    )


def _workload(target: Target, name: str, app: str) -> str:
    obj = parse_json(target.kubectl("-n", NS, "get", "statefulset", name, "-o", "json"))
    meta, status = obj["metadata"], obj["status"]
    replicas = obj["spec"]["replicas"]
    access(
        obj["kind"] == "StatefulSet"
        and obj["apiVersion"] == "apps/v1"
        and meta["name"] == name
        and meta["namespace"] == NS
        and valid_uid(meta["uid"])
        and not meta.get("deletionTimestamp")
        and meta["annotations"][TRACKING] == f"{app}:apps/StatefulSet:{NS}/{name}",
        "Infrastructure: reconcile the original StatefulSet ownership",
    )
    access(
        type(meta["generation"]) is int
        and type(status["observedGeneration"]) is int
        and status["observedGeneration"] == meta["generation"] > 0
        and type(replicas) is int
        and type(status["readyReplicas"]) is int
        and status["readyReplicas"] == replicas > 0
        and status["currentRevision"]
        == required_text(status["updateRevision"], "update revision"),
        "Infrastructure: restore the enrolled Ready foundations",
    )
    return str(meta["uid"])


def observe(
    session: Path, checked: ApprovedCheckout, target: Target, grant: Doc
) -> Doc:
    digest = grant["descriptor"]
    graph = foundation_graph(session, checked, target, digest)
    apps = {}
    sets = {}
    for name in APPS:
        app = "perfeng-checkout-439-" + name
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
        uid = live["metadata"]["uid"]
        access(
            uid == grant["applications"][app]
            and {"kind": "Application", "name": app, "uid": uid} in graph["members"]
            and live["spec"] == desired["spec"]
            and not live["metadata"].get("deletionTimestamp"),
            "Infrastructure: reconcile the original foundation Application",
        )
        completed(live, revision)
        apps[app] = dict(uid=uid, revision=revision)
        sets[name] = _workload(target, name, app)
    job, _ = retained_job(checked)
    destination = read_destination_enrollment(session / "enrollment", target.uid, job)[
        "destination"
    ]
    Database(
        destination, session / "database", grant["forwardPort"]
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
    session: Path, checked: ApprovedCheckout, target: Target, grant: Doc
) -> Doc:
    report = observe(session, checked, target, grant)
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
