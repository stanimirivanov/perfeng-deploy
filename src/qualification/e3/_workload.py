"""Review the namespaced workload destinations and a rejected Control Plane sync."""

import re

from handoff.canonical_json import parse_json
from handoff.delivery.checkout import ApprovedCheckout

from ._scope import Document, need


def destinations(checked: ApprovedCheckout) -> list[str]:
    """Include explicit member namespaces as well as each Application destination."""
    workloads = {
        r["name"] for r in checked.index["applications"] if r["stage"] == "workloads"
    }
    defaults = {
        app["metadata"]["name"]: app["spec"]["destination"]["namespace"]
        for raw in checked.enrollment.values()
        if (app := parse_json(raw))["kind"] == "Application"
        and app["metadata"]["name"] in workloads
    }
    need(defaults.keys() == workloads, "missing workload Application")
    namespaces = set(defaults.values())
    for row in checked.index["members"]:
        if row["artifact"] == "workload" and row["application"] in defaults:
            obj = parse_json(checked.members[row["path"]])
            namespaces.add(
                obj["metadata"].get("namespace", defaults[row["application"]])
            )
    return sorted(namespaces)


def rejected_scope(app: Document, operation: Document, finished: str) -> None:
    """Recognize only Argo's terminal, pre-apply rejection of the two RBAC tasks."""
    state = app["status"]["operationState"]
    result = state["syncResult"]
    spec = app["spec"]
    project = "perfeng-checkout-439"
    message = f"namespace perf-generators is not permitted in project '{project}'"
    expected = [
        dict(
            group="rbac.authorization.k8s.io",
            kind=kind,
            message=message,
            name="control-plane-job-controller",
            namespace="perf-generators",
            status="SyncFailed",
            syncPhase="Sync",
            version="v1",
        )
        for kind in ("Role", "RoleBinding")
    ]
    need(
        app["metadata"]["name"] == project + "-control-plane"
        and spec["project"] == project
        and state["phase"] == "Failed"
        and state["finishedAt"] == finished
        and state["message"]
        == "one or more synchronization tasks are not valid: " + message
        and state["operation"] == {**operation, "retry": {}}
        and result["revision"] == operation["sync"]["revision"]
        and result["source"] == spec["source"]
        and sorted(result["resources"], key=lambda row: row["kind"]) == expected,
        "previous operation differs from the reviewed namespace rejection",
    )


def completed_console_sync(app: Document, actor: str, previous: str) -> None:
    """Bind the upgrade to the successful writer operation on the preceding graph."""
    spec = app["spec"]
    source = spec["source"]
    state = app["status"]["operationState"]
    result = state["syncResult"]
    compared = app["status"]["sync"]["comparedTo"]
    need(
        app["metadata"]["name"] == "perfeng-checkout-439-console"
        and actor == "system:serviceaccount:argocd:workload-sync"
        and re.fullmatch(r"sha256:[0-9a-f]{64}", previous) is not None
        and previous != source["targetRevision"]
        and compared["source"] == source
        and compared["destination"] == spec["destination"]
        and state["phase"] == "Succeeded"
        and bool(state["finishedAt"])
        and state["operation"]
        == {
            "initiatedBy": {"username": actor},
            "retry": {},
            "sync": {"revision": previous},
        }
        and result["revision"] == previous
        and result["source"] == {**source, "targetRevision": previous},
        "Console upgrade requires the reviewed successful previous graph and current comparison",
    )
