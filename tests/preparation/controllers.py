"""Recorded controller responses and isolated readiness predecessor for later tests."""

from hashlib import sha256
import json
from uuid import uuid4
from activation.session import save
from inputs.observer import reconciled_graph

PREFIX = "perfeng-checkout-439-"


def reconcile(app, operation):
    revision = operation["sync"]["revision"]
    start = "2026-12-21T11:00:00Z"
    app["status"] = dict(
        history=[dict(id=0, revision=revision, deployStartedAt=start)],
        sync=dict(status="Synced", revision=revision),
        health=dict(status="Healthy"),
        operationState=dict(
            phase="Succeeded",
            startedAt=start,
            operation=operation,
            syncResult=dict(revision=revision),
        ),
    )
    name = app["metadata"]["name"].removeprefix(PREFIX)
    return dict(
        apiVersion="apps/v1",
        kind="StatefulSet",
        metadata=dict(
            name=name,
            namespace="perf-platform",
            uid=name + "-controller-uid",
            generation=1,
            annotations={
                "argocd.argoproj.io/tracking-id": f"{PREFIX}{name}:apps/StatefulSet:perf-platform/{name}"
            },
        ),
        spec=dict(replicas=1),
        status=dict(
            observedGeneration=1,
            readyReplicas=1,
            currentRevision="v1",
            updateRevision="v1",
        ),
    )


def predecessor(session, grant):
    apps = reconciled_graph(session, grant["descriptor"])
    scope = {k: grant[k] for k in ("descriptor", "targetUid", "forwardPort")}
    states = {}
    identities = {}
    attempts = {}
    directory = session / "foundations"
    directory.mkdir()
    for name in ("postgres", "seaweedfs"):
        app = apps[PREFIX + name]
        revision = app["spec"]["source"]["targetRevision"]
        attempt = attempts[PREFIX + name] = str(uuid4())
        operation = dict(
            info=[dict(name="foundation-attempt", value=attempt)],
            initiatedBy=dict(username="system:serviceaccount:argocd:foundation-sync"),
            sync=dict(revision=revision),
        )
        states[name] = reconcile(app, operation)
        uid = app["metadata"]["uid"]
        patch = [
            dict(op="test", path="/metadata/uid", value=uid),
            dict(op="test", path="/metadata/resourceVersion", value="15"),
            dict(op="add", path="/operation", value=operation),
        ]
        (directory / (PREFIX + name + ".attempt")).write_text(
            json.dumps(patch, sort_keys=True, indent=2) + "\n"
        )
        identities[PREFIX + name] = dict(
            uid=uid,
            revision=revision,
            attempt=attempt,
            historyId=0,
            startedAt=app["status"]["operationState"]["startedAt"],
        )
    save(
        session / "enrollment/foundations.json",
        dict(
            **scope,
            syncAttempts=attempts,
            applications={k: v["uid"] for k, v in identities.items()},
        ),
    )
    scope.pop("forwardPort")
    result = dict(
        **scope,
        rootUid="root-uid",
        applications=identities,
        statefulSets={k: v["metadata"]["uid"] for k, v in states.items()},
        ready=True,
        destination=grant["destination"],
    )
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n\n").encode()
    (directory / "readiness.json").write_bytes(raw)
    grant["readinessDigest"] = "sha256:" + sha256(raw).hexdigest()
    return apps, states
