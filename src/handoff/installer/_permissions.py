"""Review positive named grants and explicitly prohibited Kubernetes authority."""

from handoff._stage_verifier import RowCheck
from handoff.delivery.checkout import ApprovedCheckout
from ._access import Connection
from ._checks import access
from ._probe import call

APP = "applications.argoproj.io"


def permission(
    k: Connection, namespace: str, verb: str, resource: str, *, allowed: bool
) -> None:
    """Distinguish a definitive access review from an unavailable review."""
    reply = call([*k.command(), "-n", namespace, "auth", "can-i", verb, resource])
    expected = (0, b"yes") if allowed else (1, b"no")
    access(
        (reply.returncode, reply.stdout.strip()) == expected,
        f"Infrastructure: review scoped {verb} permission on {namespace}/{resource} (expected {expected[1].decode()})",
    )


def named_reads(k: Connection, approved: ApprovedCheckout, stage: str) -> None:
    """Check only the released requirements due by this stage, without fetching values."""
    order = {s: i for i, s in enumerate(approved.stages)}
    access(stage in order, "Deploy: restore the selected preflight stage")
    for group in ("requirements", "controllerReadiness"):
        for row in approved.handoff[group]:
            if RowCheck.select(row, order, order[stage]).consumers:
                resource = {"Secret": "secrets", "ConfigMap": "configmaps"}[row["kind"]]
                name = resource + "/" + row["name"]
                permission(k, row["namespace"], "get", name, allowed=True)
                for verb in ("patch", "update", "delete"):
                    permission(k, row["namespace"], verb, name, allowed=False)
    for namespace in {"perf-platform", "perf-generators"}:
        for verb in ("list", "create", "get", "watch"):
            permission(k, namespace, verb, "secrets", allowed=False)
    permission(k, "argocd", "patch", APP, allowed=False)


def writer_access(k: Connection, approved: ApprovedCheckout) -> None:
    """Require only selected workload get/patch and reject broad dispatch authority."""
    names = [
        a["name"] for a in approved.index["applications"] if a["stage"] == "workloads"
    ]
    access(names, "Deploy: approved release has no workload Applications")
    for name in names:
        for verb in ("get", "patch", "delete", "update"):
            permission(
                k, "argocd", verb, APP + "/" + name, allowed=verb in ("get", "patch")
            )
    for verb in ("create", "patch", "delete"):
        permission(k, "argocd", verb, APP, allowed=False)
    for namespace in ("perf-platform", "perf-generators"):
        for verb in ("get", "list", "create", "watch"):
            permission(k, namespace, verb, "secrets", allowed=False)
