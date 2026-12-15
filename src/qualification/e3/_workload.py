"""Review the namespaced workload destinations and a rejected Control Plane sync."""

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
