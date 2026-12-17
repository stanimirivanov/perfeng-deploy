"""One disposable, explicitly selected Argo first sync."""

import argparse
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
import sys

from handoff.canonical_json import encode, parse_json
from handoff.oci_release import verified_checkout
from handoff.trust import resolve_approval
from ._scope import Document, need
from ._workload import completed_console_sync, rejected_scope
from ._writer import call, enrolled_writer_config, read, registered_writer_config

ACTOR = "system:serviceaccount:argocd:foundation-sync"
APPS = ("perfeng-checkout-439-postgres", "perfeng-checkout-439-seaweedfs")


def operation_patch(
    app: Document,
    desired: Document,
    args: argparse.Namespace,
    actor: str,
) -> bytes | None:
    """Bind the operation to the reviewed Application incarnation and current spec."""
    uid = args.uid
    upgrade_from = getattr(args, "upgrade_console_from", None)
    retry_finished = getattr(args, "retry_finished", None)
    meta = app["metadata"]
    need(
        app["spec"] == desired["spec"]
        and meta["name"] == args.application
        and meta["uid"] == uid
        and isinstance(meta.get("resourceVersion"), str)
        and bool(meta["resourceVersion"])
        and not meta.get("deletionTimestamp")
        and not app.get("operation"),
        "Application differs from the reviewed first-sync state",
    )
    comparison = app.get("status", {}).get("sync", {})
    revision = desired["spec"]["source"]["targetRevision"]
    if args.action == "foundation-sync" and comparison.get("status") == "Synced":
        status = app["status"]
        state = status["operationState"]
        operation = state["operation"]
        need(
            comparison["revision"] == revision
            and status["health"]["status"] == "Healthy"
            and state["phase"] == "Succeeded"
            and state["syncResult"]["revision"] == revision
            and operation["initiatedBy"]["username"] == actor
            and operation["sync"]["revision"] == revision,
            "completed foundation sync differs from approval; inspect Argo",
        )
        return None
    need(
        comparison.get("status") == "OutOfSync"
        and comparison.get("revision") == revision,
        "wait for Argo to compare the approved revision before first sync",
    )
    operation = {
        "initiatedBy": {"username": actor},
        "sync": {"revision": revision},
    }
    if upgrade_from is not None:
        completed_console_sync(app, actor, upgrade_from)
    elif retry_finished is None:
        need(not app.get("status", {}).get("operationState"), "existing sync operation")
    else:
        rejected_scope(app, operation, retry_finished)
    return encode(
        [
            {"op": "test", "path": "/metadata/uid", "value": uid},
            {
                "op": "test",
                "path": "/metadata/resourceVersion",
                "value": meta["resourceVersion"],
            },
            {"op": "add", "path": "/operation", "value": operation},
        ]
    )


def sync(args: argparse.Namespace) -> None:
    """Revalidate all due rows as the last external action before a single PATCH."""
    approval = resolve_approval(args.enrollment, args.digest, retained=args.release)
    checked, _ = verified_checkout(
        args.release / "layout", approval.descriptor, approval.bundle
    )
    workload = args.action == "workload-sync"
    stage = "workloads" if workload else "foundations"
    expected_actor = "system:serviceaccount:argocd:workload-sync" if workload else ACTOR
    if workload:
        need(
            any(
                row["name"] == args.application and row["stage"] == stage
                for row in checked.index["applications"]
            ),
            "Application is outside the released workload stage",
        )
    (desired,) = (
        doc
        for raw in checked.enrollment.values()
        if (doc := parse_json(raw)).get("kind") == "Application"
        and doc["metadata"]["name"] == args.application
    )
    reg = parse_json(args.registration.read_bytes())
    if workload and args.upgrade_console_from is not None:
        need(
            reg["context"] == "kind-perfeng-audit70-disposable",
            "Console upgrade requires the enrolled audit70 disposable target",
        )
    with TemporaryDirectory() as tmp:
        writer_config = registered_writer_config if workload else enrolled_writer_config
        k = writer_config(reg, args.writer, Path(tmp), args.enrollment).command()
        actor = read(k, "auth", "whoami")["status"]["userInfo"]["username"]
        need(actor == expected_actor, "expected the enrolled stage writer")
        target = read(k, "get", "namespace", "kube-system")["metadata"]["uid"]
        need(target == reg["kubeSystemUid"], "writer target differs from registration")
        name = args.application
        live = read(k, "-n", "argocd", "get", "applications.argoproj.io", name)
        patch = operation_patch(live, desired, args, actor)
        require_verdict(args, stage, target)
        if patch is None:
            sys.stdout.write("Approved foundation sync already complete\n")
            return
        response = call(
            [
                *k,
                "-n",
                "argocd",
                "patch",
                "applications.argoproj.io",
                name,
                "--type=json",
                "--patch-file=/dev/stdin",
                "-o",
                "name",
            ],
            patch,
        )
        need(
            response.returncode == 0,
            "sync acknowledgement unavailable; inspect Argo before recovery",
        )


@dataclass(frozen=True)
class StageInputs:
    """Inputs for the same verify-stage invocation used by every dispatcher."""

    release: Path
    digest: str
    enrollment: Path
    registration: Path
    evidence: Path


def require_verdict(
    args: argparse.Namespace | StageInputs, stage: str, target: str
) -> None:
    verdict = call(
        [
            sys.executable,
            "-m",
            "handoff",
            "verify-stage",
            args.release,
            args.digest,
            "--checkout-enrollment",
            args.enrollment,
            "--registration",
            args.registration,
            "--stage",
            stage,
            "--evidence",
            args.evidence,
        ]
    )
    need(verdict.returncode == 0, "stage evidence incomplete or stale")
    report = parse_json(verdict.stdout)
    need(
        report["eligible"] is True
        and report["targetUid"] == target
        and report["descriptor"] == args.digest
        and report["stage"] == stage,
        "stage verdict differs from dispatch",
    )
