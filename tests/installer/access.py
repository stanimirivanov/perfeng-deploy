"""Independent grants for the recorded observer and workload writer."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess

from activation.stage import consumer, input_row, staged_release
from inputs.observer import UID


def access_release():
    """Exercise all stages, including an optional, a controller and a future Secret."""
    value = staged_release()
    child = deepcopy(value.graph[0])
    child.manifest["metadata"]["name"] = "service"
    child.manifest["spec"]["destination"]["namespace"] = "perf-generators"
    value.graph.append(child)
    value.applications.append(
        dict(
            value.applications[1],
            name="service",
            stage="workloads",
            namespace="perf-generators",
        )
    )
    pod = consumer(
        "service", "workloads", [("secretRef", {"name": "worker-auth"})], value.revision
    )
    value.graph.append(pod._replace(application="service", namespace="perf-generators"))
    row = input_row("worker-auth", "Secret", "Infrastructure")
    value.deliveries["inputs"].append(dict(row, namespace="perf-generators"))
    return value


def kubernetes(cmd, raw, change, reviews):
    """Reject resource writes and reads other than identity, target and worker."""
    config = Path(cmd[cmd.index("--kubeconfig") + 1])
    assert config.stat().st_mode & 0o777 == 0o600
    assert config.is_file() and config.parent.stat().st_mode & 0o777 == 0o700
    assert cmd[1:6] == [
        "--kubeconfig",
        str(config),
        "--context",
        "kind-perfeng-session-disposable",
        "--request-timeout=8s",
    ]
    if cmd[6:] == ["auth", "whoami", "-o", "json"]:
        data = identity(actor(config), change)
    elif "--raw" in cmd:
        return review(cmd, raw, actor(config), change, reviews)
    elif cmd[6:8] == ["get", "node"]:
        data = b'{"metadata":{"uid":"worker-1"}}'
    else:
        assert cmd[6:] == ["get", "namespace", "kube-system", "-o", "json"]
        data = json.dumps(
            {"metadata": {"uid": "other" if change == "uid" else UID}}
        ).encode()
    return subprocess.CompletedProcess(cmd, 0, data)


def actor(config):
    token = json.loads(config.read_bytes())["users"][0]["user"]["token"]
    return {"test-token": "observer", "sync-token": "writer"}[token]


def identity(caller, change):
    name = {
        "observer": "system:serviceaccount:perf-platform:stage-observer",
        "writer": "system:serviceaccount:argocd:workload-sync",
    }[caller]
    if change == {"observer": "observer", "writer": "actor"}[caller]:
        name = "wrong"
    return json.dumps({"status": {"userInfo": {"username": name}}}).encode()


APP = "applications/"
PULL = "secrets/perfeng-control-plane-registry"
IMAGE_INPUTS = {
    PULL,
    "secrets/perfeng-control-plane-database",
    "configmaps/perfeng-checkout-439-postgres-ca",
}
DUE = {
    "secrets/perfeng-s3-server-auth-v3",
    "configmaps/external-database-ca",
    "configmaps/issued-ca",
    "secrets/optional-audit",
    "secrets/later-required",
}
EXTRA = {
    "observer-patch": ("observer", "argocd", "patch", APP + "service"),
    "writer-read": ("writer", "perf-platform", "get", PULL),
    "root-patch": ("writer", "argocd", "patch", APP + "root"),
    "foundation-patch": ("writer", "argocd", "patch", APP + "foundations"),
    "run-only": ("observer", "perf-platform", "get", "secrets/future-worker"),
    "writer-future": ("writer", "perf-platform", "get", "secrets/future-worker"),
    "writer-update": ("writer", "perf-generators", "update", "secrets/worker-auth"),
    "writer-watch": ("writer", "perf-platform", "watch", "secrets/optional-audit"),
    "observer-update": ("observer", "perf-platform", "update", "configmaps/issued-ca"),
    "excess": ("observer", "perf-platform", "list", "secrets"),
    "broad-patch": ("writer", "argocd", "patch", "applications"),
}
GRANTS = {("observer", "perf-platform", "get", name) for name in IMAGE_INPUTS | DUE} | {
    ("observer", "perf-generators", "get", "secrets/worker-auth"),
    ("writer", "argocd", "get", APP + "service"),
    ("writer", "argocd", "patch", APP + "service"),
    ("writer", "argocd", "get", APP + "perfeng-checkout-439-seaweedfs"),
    ("writer", "argocd", "patch", APP + "perfeng-checkout-439-seaweedfs"),
}
MISSING = {
    "missing-read": ("observer", "perf-platform", "get", PULL),
    "missing-get": ("writer", "argocd", "get", APP + "service"),
    "missing-controller": ("observer", "perf-platform", "get", "configmaps/issued-ca"),
}


def request_key(raw, caller):
    """Allow only an exact namespaced review, never a resource operation."""
    request = json.loads(raw)
    assert request["apiVersion"] == "authorization.k8s.io/v1"
    assert request["kind"] == "SelfSubjectAccessReview"
    attrs = request["spec"]["resourceAttributes"]
    assert request["spec"] == {"resourceAttributes": attrs}
    resource = attrs["resource"]
    if resource == "applications":
        assert (attrs["group"], attrs["version"]) == ("argoproj.io", "v1alpha1")
    else:
        assert resource in {"secrets", "configmaps"}
        assert "group" not in attrs and attrs["version"] == "v1"
    if "name" in attrs:
        resource += "/" + attrs["name"]
    return request, (caller, attrs["namespace"], attrs["verb"], resource)


def review(cmd, raw, caller, change, reviews):
    assert cmd[6:] == [
        "create",
        "--raw",
        "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
        "-f",
        "-",
    ]
    reply, key = request_key(raw, caller)
    reviews.append(key)
    allowed = (
        key in GRANTS
        and key != MISSING.get(change)
        and not (change == "denied" and key[2] == "patch")
    ) or key == EXTRA.get(change)
    reply["status"] = {"allowed": allowed, "reason": "private-test-diagnostic"}
    if key == EXTRA["writer-read"]:
        return denial(cmd, reply, change)
    if change == "evaluation-allow" and allowed:
        reply["status"]["evaluationError"] = "private-test-diagnostic"
    if change == "conflict" and allowed:
        reply["status"]["denied"] = True
    return subprocess.CompletedProcess(cmd, 0, json.dumps(reply).encode())


def denial(cmd, reply, change):
    """Corrupt only a normally forbidden named Secret review."""
    if change == "timeout":
        raise subprocess.TimeoutExpired(cmd, 90, stderr=b"private-test-diagnostic")
    if change == "malformed":
        return subprocess.CompletedProcess(cmd, 0, b"private-test-diagnostic")
    if change == "wrong-request":
        reply["spec"]["resourceAttributes"]["name"] = "other"
    if change == "evaluation-deny":
        reply["status"]["evaluationError"] = "private-test-diagnostic"
    if change == "no-answer":
        del reply["status"]["allowed"]
    if change == "false-like":
        reply["status"]["allowed"] = 0
    return subprocess.CompletedProcess(
        cmd,
        int(change == "transport-error"),
        json.dumps(reply).encode(),
        b"private-test-diagnostic",
    )


def expected_reviews():
    """Cover both actors, every released name and the namespace-wide boundaries."""
    for actor_name in ("observer", "writer"):
        for namespace, resources in {
            "perf-platform": DUE | {"secrets/future-worker"},
            "perf-generators": {"secrets/worker-auth"},
            "argocd": {
                APP + name
                for name in ("root", "foundations", "preparation", "service", "run")
            },
        }.items():
            for name in resources:
                for verb in ("get", "patch", "update", "delete", "list", "watch"):
                    if (actor_name, namespace, verb) != ("observer", "argocd", "get"):
                        yield actor_name, namespace, verb, name
            for kind in {item.split("/")[0] for item in resources}:
                for verb in (
                    "get",
                    "patch",
                    "update",
                    "delete",
                    "list",
                    "watch",
                    "create",
                    "deletecollection",
                ):
                    yield actor_name, namespace, verb, kind
