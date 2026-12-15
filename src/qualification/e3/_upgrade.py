"""Enroll and sync one approved Console graph, or observe its completed operation."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
import re
import sys
import time

from handoff.canonical_json import encode, parse_json
from handoff.delivery.checkout import approved_checkout
from ._foundation import require_verdict, sync
from ._scope import Document, Hold, enrolled, need
from ._upgrade_guard import NAME, next_guard, operation, validate_policy
from ._writer import call, read


def _config(
    record: Document, enrollment: Path, tmp: Path
) -> tuple[list[str], Document]:
    context = record["context"]
    need(
        context == "kind-perfeng-audit70-disposable",
        "expected enrolled audit70 disposable target",
    )
    raw = read(
        ["kubectl", "--kubeconfig", record["kubeconfig"], "--context", context],
        "config",
        "view",
        "--minify",
        "--raw",
    )
    (cluster,) = raw["clusters"]
    conn = parse_json(
        (
            enrollment / "first-create" / (record["kubeSystemUid"] + ".cluster.json")
        ).read_bytes()
    )
    need(
        cluster["cluster"] == conn
        and set(conn) == {"server", "certificate-authority-data"}
        and re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", conn["server"])
        and raw["current-context"] == context,
        "Infrastructure connection differs from enrollment",
    )
    (user,) = raw["users"]
    need(
        set(user["user"]) == {"client-certificate-data", "client-key-data"},
        "expected inline Infrastructure certificate",
    )
    config = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [cluster],
        "users": [user],
        "current-context": context,
        "contexts": [
            {
                "name": context,
                "context": {"cluster": cluster["name"], "user": user["name"]},
            }
        ],
    }
    path = tmp / "infra.json"
    path.write_bytes(encode(config))
    k = [
        "kubectl",
        "--kubeconfig",
        str(path),
        "--context",
        context,
        "--request-timeout=8s",
    ]
    need(
        read(k, "get", "ns", "kube-system")["metadata"]["uid"]
        == record["kubeSystemUid"],
        "target UID differs",
    )
    return k, config


def _patch(k: list[str], obj: Document, path: str, value: str) -> None:
    meta = obj["metadata"]
    tests = [
        dict(op="test", path="/metadata/" + key, value=meta[key])
        for key in ("uid", "resourceVersion")
    ]
    args = ["-n", meta["namespace"]] if "namespace" in meta else []
    result = call(
        [
            *k,
            *args,
            "patch",
            obj["kind"],
            meta["name"],
            "--type=json",
            "--patch-file=/dev/stdin",
            "-o",
            "name",
        ],
        encode([*tests, dict(op="replace", path=path, value=value)]),
    )
    need(
        result.returncode == 0,
        "update not acknowledged; inspect the target before resuming",
    )


def _live(k: list[str]) -> Document:
    return read(k, "-n", "argocd", "get", "application", NAME)


def completed(app: Document, spec: Document) -> bool:
    status = app["status"]
    state = status.get("operationState", {})
    rev = spec["source"]["targetRevision"]
    return bool(
        not app["metadata"].get("deletionTimestamp")
        and not app.get("operation")
        and app["spec"] == spec
        and state.get("phase") == "Succeeded"
        and state.get("finishedAt")
        and state.get("operation") == {**operation(rev), "retry": {}}
        and state["syncResult"]["revision"] == rev
        and state["syncResult"]["source"] == spec["source"]
        and status["sync"].get("comparedTo")
        == {"source": spec["source"], "destination": spec["destination"]}
        and status["sync"]["status"] == "Synced"
        and status["sync"]["revision"] == rev
        and status["health"]["status"] == "Healthy"
    )


def _policy(k: list[str], names: list[str]) -> Document:
    name = "workload-sync"
    pol = read(k, "get", "validatingadmissionpolicy", name)
    bind = read(k, "get", "validatingadmissionpolicybinding", name)
    sa = read(k, "-n", "argocd", "get", "serviceaccount", name)
    validate_policy(pol["spec"], bind["spec"], sa["metadata"]["uid"], names)
    return pol


def _prepare(
    k: list[str], args: argparse.Namespace, spec: Document, names: list[str]
) -> None:
    live = _live(k)
    uid = live["metadata"]["uid"]
    target = spec["source"]["targetRevision"]
    state = live["status"]["operationState"]
    previous = state["syncResult"]["revision"]
    old_source = {**spec["source"], "targetRevision": previous}
    need(
        not live["metadata"].get("deletionTimestamp")
        and not live.get("operation")
        and live["spec"] in (spec, {**spec, "source": old_source})
        and spec["syncPolicy"]["automated"]["enabled"] is False
        and state["phase"] == "Succeeded"
        and state["finishedAt"]
        and state["operation"] == {**operation(previous), "retry": {}}
        and state["syncResult"]["source"] == old_source,
        "previous Console sync or live spec differs",
    )
    pol = _policy(k, names)
    current = pol["spec"]["validations"][2]["expression"]
    wanted = next_guard(current, uid, previous, target)
    need(args.uid == uid, "Console UID changed before enrollment")
    args.upgrade_console_from = previous
    if current != wanted:
        _patch(k, pol, "/spec/validations/2/expression", wanted)
    for _ in range(30):
        pol = _policy(k, names)
        need(
            pol["spec"]["validations"][2]["expression"] == wanted,
            "Console admission guard changed",
        )
        if (
            pol.get("status", {}).get("observedGeneration")
            == pol["metadata"]["generation"]
        ):
            break
        time.sleep(1)
    else:
        raise Hold("admission policy not observed")
    need(
        not pol["status"].get("typeChecking", {}).get("expressionWarnings"),
        "admission type check failed",
    )
    if live["spec"] != spec:
        _patch(k, live, "/spec/source/targetRevision", target)


def _token(
    k: list[str], config: Document, namespace: str, role: str, path: Path
) -> None:
    reply = call([*k, "-n", namespace, "create", "token", role, "--duration=10m"])
    need(reply.returncode == 0, "scoped service account token unavailable")
    user = {**config["users"][0], "user": {"token": reply.stdout.decode().strip()}}
    path.write_bytes(encode({**config, "users": [user]}))


def _dispatch(
    k: list[str], config: Document, args: argparse.Namespace, spec: Document
) -> None:
    target = spec["source"]["targetRevision"]
    for _ in range(90):
        live = _live(k)
        need(
            live["metadata"]["uid"] == args.uid and live["spec"] == spec,
            "Console changed during comparison",
        )
        s = live["status"]["sync"]
        if s["status"] == "OutOfSync" and s["revision"] == target:
            break
        time.sleep(2)
    else:
        raise Hold("comparison timed out")
    _token(k, config, "argocd", "workload-sync", args.writer)
    sync(args)
    _wait_for_health(k, args.uid, spec)


def _wait_for_health(k: list[str], uid: str, spec: Document) -> None:
    target = spec["source"]["targetRevision"]
    for _ in range(120):
        live = _live(k)
        need(
            live["metadata"]["uid"] == uid and live["spec"] == spec,
            "Console changed after dispatch",
        )
        if completed(live, spec):
            return
        state = live["status"].get("operationState", {})
        if state.get("syncResult", {}).get("revision") == target:
            need(
                state.get("phase") not in {"Failed", "Error"},
                "Console sync failed; inspect the original operation",
            )
        time.sleep(2)
    raise Hold("inspect the pending Console sync")


def _observe(k: list[str], live: Document, spec: Document) -> bool:
    if completed(live, spec):
        return True
    expected = operation(spec["source"]["targetRevision"])
    prior = live["status"].get("operationState", {}).get("operation")
    if live["spec"] == spec and (
        live.get("operation") in (expected, {**expected, "retry": {}})
        or prior == {**expected, "retry": {}}
    ):
        _wait_for_health(k, live["metadata"]["uid"], spec)
        return True
    return False


def _selection(args: argparse.Namespace) -> tuple[Document, list[str]]:
    session = args.session
    args.release = session / "anonymous"
    args.enrollment = session / "enrollment"
    args.registration = session / "workloads/registration.json"
    args.evidence = session / "workloads/evidence"
    receipt = parse_json((args.release / "receipt.json").read_bytes())
    args.digest = receipt["descriptor"].split("@")[1]
    checked = approved_checkout(args.release, args.digest, args.enrollment)
    (app,) = [
        o
        for raw in checked.enrollment.values()
        if (o := parse_json(raw))["kind"] == "Application"
        and o["metadata"]["name"] == NAME
    ]
    names = [
        r["name"] for r in checked.index["applications"] if r["stage"] == "workloads"
    ]
    need(NAME in names, "Console outside release workloads")
    return app["spec"], names


def upgrade(args: argparse.Namespace) -> None:
    spec, names = _selection(args)
    record = enrolled(args.enrollment, parse_json(args.registration.read_bytes()))
    with TemporaryDirectory() as temp:
        tmp = Path(temp)
        k, config = _config(record, args.enrollment, tmp)
        live = _live(k)
        args.uid = live["metadata"]["uid"]
        if _observe(k, live, spec):
            sys.stdout.write(
                "Console Synced Healthy; approved operation already succeeded; zero writes\n"
            )
            return
        observer = tmp / "observer.json"
        _token(k, config, "perf-platform", "stage-observer", observer)
        registration = parse_json(args.registration.read_bytes())
        args.registration = tmp / "registration.json"
        args.registration.write_bytes(
            encode({**registration, "kubeconfig": str(observer)})
        )
        require_verdict(args, "workloads", record["kubeSystemUid"])
        args.action = "workload-sync"
        args.application = NAME
        args.writer = tmp / "token.json"
        _prepare(k, args, spec, names)
        _dispatch(k, config, args, spec)
        sys.stdout.write("Console Synced Healthy; approved operation succeeded\n")
