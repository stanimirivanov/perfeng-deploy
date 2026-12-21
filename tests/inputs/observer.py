"""Fresh interpreter fixture with only the registered metadata and identity calls."""

from importlib import resources
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from activation.stage import CA, Destination, recording_processes
from handoff.installer import main

UID = "6d979560-8077-4ee9-a2e4-f0be16412756"


def inspect_session():
    """Run the shipped entry point against the fixture's retained approval."""
    session = Path(sys.argv[1])
    api = Destination()
    api.cluster_uid = UID
    change = os.environ.get("OBSERVATION")
    if (session / "ca.crt").exists():
        api.objects[CA] = ("configmaps", "generated-ca-uid")
    else:
        api.objects.pop(CA)
    if change == "new-version":
        api.versions[CA] = "10"
    if change == "absent":
        api.objects.clear()
    if change == "unavailable":
        api.failures = {name: (403, {}) for name in api.objects}
    if change == "replaced":
        api.objects[CA] = ("configmaps", "replacement")
    original = resources.files
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            resources,
            "files",
            lambda name: (
                session / "anonymous/packages"
                if name == "handoff.registry"
                else original(name)
            ),
        )
        recording_processes(patch, api)
        recorded = subprocess.run

        def observe(args, **kwargs):
            if args[0] == "kubectl" and args[6] in ("get", "auth"):
                if args[6] == "get":
                    assert args[7:9] == ["namespaces", "kube-system"]
                    doc = {
                        "kind": "Namespace",
                        "metadata": {"name": "kube-system", "uid": UID},
                    }
                else:
                    doc = {
                        "status": {
                            "userInfo": {
                                "uid": "observer-uid",
                                "username": "system:serviceaccount:perf-platform:stage-observer",
                            }
                        }
                    }
                return subprocess.CompletedProcess(
                    args, 0, stdout=json.dumps(doc).encode()
                )
            return recorded(args, **kwargs)

        patch.setattr(subprocess, "run", observe)
        return main(["preflight", str(session), "--stage", "preparation"])


def reconciled_graph(session, digest):
    """Supply the predecessor only in isolated post-sync writer tests."""
    from handoff.delivery.checkout import approved_checkout
    from activation.session import save

    checked = approved_checkout(session / "anonymous", digest, session / "enrollment")
    root = checked.root
    name = root["metadata"]["name"]
    root["metadata"]["uid"] = "root-uid"
    operation = {"name": "reviewed-root-diff", "value": "review"}
    root["status"] = {
        "operationState": {
            "phase": "Succeeded",
            "operation": {"info": [operation]},
            "startedAt": "start",
        }
    }
    live = {name: root}
    members = []
    for raw in checked.enrollment.values():
        doc = json.loads(raw)
        meta = doc["metadata"]
        child = meta["name"]
        if doc["kind"] == "Namespace":
            meta.update(
                uid="ns-uid",
                annotations={
                    "argocd.argoproj.io/tracking-id": f"{name}:/Namespace:{root['spec']['destination']['namespace']}/{child}"
                },
            )
            live[child] = doc
            members.append(dict(kind="Namespace", name=child, uid="ns-uid"))
            continue
        meta.update(uid="app-uid", resourceVersion="15")
        meta.setdefault("annotations", {})["argocd.argoproj.io/tracking-id"] = (
            f"{name}:argoproj.io/Application:argocd/{child}"
        )
        doc["status"] = {
            "sync": {
                "revision": doc["spec"]["source"]["targetRevision"],
                "status": "OutOfSync",
            }
        }
        live[child] = doc
        members.append(dict(kind="Application", name=child, uid="app-uid"))
    save(
        session / "activation/root-members.json",
        dict(
            rootUid="root-uid",
            targetUid=UID,
            descriptor=digest,
            operation=operation,
            startedAt="start",
            members=members,
        ),
    )
    return live
