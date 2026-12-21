"""Recorded controller responses and isolated readiness predecessor for later tests."""

from hashlib import sha256
import json
from activation.session import save
from inputs.observer import reconciled_graph

PREFIX = "perfeng-checkout-439-"


def reconcile(app, operation):
    revision = operation["sync"]["revision"]
    app["status"] = dict(
        sync=dict(status="Synced", revision=revision),
        health=dict(status="Healthy"),
        operationState=dict(
            phase="Succeeded", operation=operation, syncResult=dict(revision=revision)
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
    for name in ("postgres", "seaweedfs"):
        app = apps[PREFIX + name]
        revision = app["spec"]["source"]["targetRevision"]
        operation = dict(
            initiatedBy=dict(username="system:serviceaccount:argocd:foundation-sync"),
            sync=dict(revision=revision),
        )
        states[name] = reconcile(app, operation)
        identities[PREFIX + name] = dict(uid=app["metadata"]["uid"], revision=revision)
    save(
        session / "enrollment/foundations.json",
        dict(**scope, applications={k: v["uid"] for k, v in identities.items()}),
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
    directory = session / "foundations"
    directory.mkdir()
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n\n").encode()
    (directory / "readiness.json").write_bytes(raw)
    grant["readinessDigest"] = "sha256:" + sha256(raw).hexdigest()
    return apps, states
