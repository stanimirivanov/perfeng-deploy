"""Exercise the guarded route against Argo and the released StatefulSets."""

import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import time

from handoff.oci_release import verified_checkout
from handoff.trust import resolve_approval
from activation.stage import install_claim
from .support import port_forward
from .postgres_inputs import STORAGE
from .audit import events


APPS = ("perfeng-checkout-439-postgres", "perfeng-checkout-439-seaweedfs")


def enroll(target, tmp, apps):
    register(target, apps)
    return sync_identity(target, tmp)


def register(target, apps):
    project = apps[0]["spec"]["project"]
    spec = {
        "sourceRepos": [apps[0]["spec"]["source"]["repoURL"]],
        "destinations": [apps[0]["spec"]["destination"]],
        "namespaceResourceWhitelist": [
            {"group": group, "kind": kind}
            for group, kind in (
                ("", "Service"),
                ("", "ConfigMap"),
                ("apps", "StatefulSet"),
                ("networking.k8s.io", "NetworkPolicy"),
            )
        ],
    }
    objects = [
        {
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "AppProject",
            "metadata": {"name": project, "namespace": "argocd"},
            "spec": spec,
        },
        *apps,
    ]
    for obj in objects:
        target.run("create", "-f", "-", data=json.dumps(obj).encode())


def sync_identity(target, tmp):
    target.run("-n", "argocd", "create", "serviceaccount", "foundation-sync")
    target.run(
        "-n",
        "argocd",
        "create",
        "role",
        "foundation-sync",
        "--verb=get,patch",
        "--resource=applications.argoproj.io",
        *["--resource-name=" + n for n in APPS],
    )
    target.run(
        "-n",
        "argocd",
        "create",
        "rolebinding",
        "foundation-sync",
        "--role=foundation-sync",
        "--serviceaccount=argocd:foundation-sync",
    )
    target.run(
        "create",
        "clusterrolebinding",
        "foundation-identify",
        "--clusterrole=lab-identity",
        "--serviceaccount=argocd:foundation-sync",
    )
    return target.actor_config(tmp, "foundation-sync", duration="10m")


def requests(target, tools):
    return [
        e
        for e in events(target, tools)
        if e["stage"] == "RequestReceived"
        and e["user"]["username"] == "system:serviceaccount:argocd:foundation-sync"
        and e["objectRef"]["resource"] == "applications"
        and e["verb"] == "patch"
    ]


def dispatch(tmp, name):
    return subprocess.run(
        [
            os.environ.get("PERFENG_INSTALLER", "perfeng-install"),
            "sync-" + name.removeprefix("perfeng-checkout-439-"),
            tmp,
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=100,
    )


def missing_server(target, tools, tmp, digest):
    """Prove both reviewed Applications refuse sync with the server input absent."""
    apps = approved_foundations(tmp, digest)
    writer = enroll(target, tmp, apps)
    identities = {}
    (tmp / "foundations/sync.kubeconfig").write_bytes(writer.read_bytes())
    grant = tmp / "enrollment/foundations.json"
    enrollment = json.loads(grant.read_bytes())
    enrollment["syncUid"] = target.obj(
        "-n", "argocd", "get", "serviceaccount", "foundation-sync"
    )["metadata"]["uid"]
    enrollment["applications"] = identities
    for app in apps:
        name = app["metadata"]["name"]
        uid = target.obj("-n", "argocd", "get", "application", name)["metadata"]["uid"]
        target.run(
            "-n",
            "argocd",
            "wait",
            "--for=jsonpath={.status.sync.status}=OutOfSync",
            "application/" + name,
            "--timeout=300s",
            timeout=310,
        )
        identities[name] = uid
        grant.write_text(json.dumps(enrollment))
        blocked = dispatch(tmp, name)
        assert (
            blocked.returncode == 1
            and b"stage evidence incomplete or stale" in blocked.stderr
        )
        assert not requests(target, tools)
    return identities


def rehearse(storage_lab, tmp, cmd, owner, registration):
    target, tools = storage_lab
    identities = registration
    digest = cmd[2]
    apps = approved_foundations(tmp, digest)
    report = json.loads((tmp / "stage.json").read_bytes())
    (row,) = [r for r in report["rows"] if r["requirement"]["name"] == STORAGE]
    receipt = tmp / "evidence" / (row["requirementDigest"].split(":")[1] + ".jwt")
    for previous, name in enumerate(identities):
        before = len(requests(target, tools))
        assert before == previous
        saved = receipt.read_bytes()
        # A genuine owner signature with an expired validity interval.
        install_claim(
            tmp,
            row,
            owner,
            claims={"iat": int(time.time()) - 120, "exp": int(time.time()) - 60},
        )
        try:
            refused = dispatch(tmp, name)
            assert (
                refused.returncode == 1
                and b"stage evidence incomplete or stale" in refused.stderr
            ), refused.stderr
            assert len(requests(target, tools)) == before
        finally:
            receipt.write_bytes(saved)
        sent = dispatch(tmp, name)
        assert sent.returncode == 0, sent.stderr
        assert len(requests(target, tools)) == before + 1
    readbacks = [
        ready(target, app, identities[app["metadata"]["name"]]) for app in apps
    ]
    check_completed(tmp, identities)
    assert len(requests(target, tools)) == len(apps)
    path = Path(os.environ["PERFENG_STORAGE19_LAB"]) / "foundation-sync.json"
    path.write_text(
        json.dumps(
            {
                "descriptor": digest,
                "requests": len(requests(target, tools)),
                "missingServerRequests": 0,
                "syncCredentialPrompts": 0,
                "staleRequests": 0,
                "completedResumeRequests": 0,
                "targetUid": target.cluster_uid(),
                "workloads": readbacks,
                "postgresTLS": postgres_tls(target, tmp),
                "readinessObservations": len(readbacks),
            }
        )
    )


def ready(target, app, uid):
    name = app["metadata"]["name"]
    revision = app["spec"]["source"]["targetRevision"]
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        live = target.obj("-n", "argocd", "get", "application", name)
        assert live["metadata"]["uid"] == uid
        status = live.get("status", {})
        phase = status.get("operationState", {}).get("phase")
        assert phase not in {"Failed", "Error"}, status.get("operationState", {}).get(
            "message"
        )
        sync = status.get("sync", {})
        if (
            phase == "Succeeded"
            and status.get("health", {}).get("status") == "Healthy"
            and sync.get("status") == "Synced"
            and sync.get("revision") == revision
        ):
            break
        time.sleep(2)
    else:
        raise AssertionError(f"{name} did not complete sync at {revision}")
    (sts,) = [r["name"] for r in status["resources"] if r["kind"] == "StatefulSet"]
    target.run(
        "-n",
        "perf-platform",
        "rollout",
        "status",
        "statefulset/" + sts,
        "--timeout=240s",
        timeout=250,
    )
    obj = target.obj("-n", "perf-platform", "get", "statefulset", sts)
    assert obj["status"]["readyReplicas"] == obj["spec"]["replicas"] > 0
    assert obj["status"]["observedGeneration"] == obj["metadata"]["generation"]
    return {
        "applicationUid": uid,
        "name": sts,
        "readyReplicas": obj["status"]["readyReplicas"],
        "revision": revision,
        "uid": obj["metadata"]["uid"],
    }


def approved_foundations(tmp, digest):
    approval = resolve_approval(tmp / "enrollment", digest, retained=tmp / "received")
    graph, _ = verified_checkout(
        tmp / "received/layout", approval.descriptor, approval.bundle
    )
    apps = [
        obj
        for raw in graph.enrollment.values()
        if (obj := json.loads(raw))["metadata"]["name"] in APPS
    ]
    assert len(apps) == 2
    return apps


def postgres_tls(target, tmp):
    """Check the serving peer over PostgreSQL SSLRequest without a database login."""
    host = "postgres.perf-platform.svc.cluster.local"
    context = ssl.create_default_context(cafile=str(tmp / "ca.crt"))
    context.hostname_checks_common_name = False
    expected = ssl.PEM_cert_to_DER_cert((tmp / "database/tls.crt").read_text())
    command = target.command(
        "-n",
        "perf-platform",
        "port-forward",
        "service/postgres",
        ":5432",
        "--address",
        "127.0.0.1",
    )
    with (
        port_forward(command) as port,
        socket.create_connection(("127.0.0.1", port), timeout=10) as client,
    ):
        client.sendall(bytes.fromhex("00000008 04d2162f"))
        assert client.recv(1) == b"S"
        with context.wrap_socket(client, server_hostname=host) as peer:
            assert peer.getpeercert(binary_form=True) == expected
            return peer.version()


def check_completed(tmp, identities):
    for name in identities:
        retry = dispatch(tmp, name)
        assert retry.returncode == 0 and b"already complete" in retry.stdout
