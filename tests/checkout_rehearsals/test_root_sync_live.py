"""Opt-in disposable rehearsal using the retained checkout and native Argo controller."""

from base64 import b64decode, b64encode
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess as sp
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from handoff import Refused
from handoff.canonical_json import encode, parse_json
from handoff.oci_release import verified_checkout
from handoff.trust import resolve_approval
from checkout_fixtures import (
    CHECKOUT_ARGO_PATCHES,
    CHECKOUT_MANIFESTS,
    project_for,
    signed,
)


pytestmark = pytest.mark.integration


def private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def wait_policy(target, *names):
    for _ in range(90):
        status = target.obj("get", "validatingadmissionpolicies", *names)
        for obj in status.get("items", [status]):
            observed = obj.get("status", {})
            if observed.get("observedGeneration") != obj["metadata"]["generation"]:
                break
            assert not observed.get("typeChecking", {}).get("expressionWarnings"), (
                observed
            )
        else:
            return
        time.sleep(0.35)
    pytest.fail("admission policy did not observe its new generation")


def sync_inputs(retained, trusted_root):
    try:
        trusted = trusted_root.read_bytes()
        receipt = parse_json((retained / "receipt.json").read_bytes())
        policy = retained_statement(retained / "policy.dsse.json")
        approved = retained_statement(retained / "approval.dsse.json")
        package, digest = receipt["descriptor"].split("@")
        if (
            not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", policy["project"])
            or approved["project"] != policy["project"]
            or approved["descriptor"] != receipt["descriptor"]
            or approved["bundle"] != receipt["bundle"]
        ):
            raise ValueError
        graph, _ = verified_checkout(
            retained / "layout", receipt["descriptor"], receipt["bundle"]
        )
    except (OSError, KeyError, TypeError, ValueError, Refused):
        pytest.fail("retained checkout inputs are invalid", pytrace=False)
    if "sha256:" + sha256(trusted).hexdigest() != policy.get("trustedRootDigest"):
        pytest.fail(
            "PERFENG_ROOT_SYNC_TRUSTED_ROOT does not match the retained policy",
            pytrace=False,
        )
    return trusted, package, digest, policy, approved, graph


def retained_statement(path):
    raw = parse_json(path.read_bytes())
    return parse_json(b64decode(raw["payload"], validate=True))


def disposable_approval(tmp, retained, trusted_root, cosign):
    """Reuse real immutable proof and issue a new lab-only Operations approval."""
    trusted, package, digest, policy, approved, graph = sync_inputs(
        retained, trusted_root
    )
    key = Ed25519PrivateKey.generate()
    enroll = tmp / "enrollment"
    local = tmp / "received"
    enroll.mkdir(mode=0o700)
    shutil.copytree(retained, local)
    (enroll / "cosign-linux-amd64").symlink_to(cosign)
    (enroll / "trusted-root.json").write_bytes(trusted)
    (enroll / "enrollment.json").write_bytes(
        encode(
            {
                "project": policy["project"],
                "package": package,
                "minimumVersion": 1,
                "operationsKey": b64encode(
                    key.public_key().public_bytes_raw()
                ).decode(),
            }
        )
    )
    now = datetime.now(UTC) - timedelta(seconds=2)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    repo = enroll / "approvals"
    repo.mkdir()
    git = [
        "git",
        "-C",
        repo,
        "-c",
        "user.name=Disposable Operations",
        "-c",
        "user.email=lab@example.invalid",
    ]
    sp.run([*git, "init", "-q"], check=True)
    file = (
        repo / f"projects/{policy['project']}/approvals/sha256/{digest[7:]}.dsse.json"
    )
    file.parent.mkdir(parents=True)
    file.write_bytes(
        signed(
            key,
            "application/vnd.perfeng.approval.v1+json",
            {**approved, "approvedAt": stamp},
        )
    )
    sp.run([*git, "add", "."], check=True)
    sp.run([*git, "commit", "-qm", "disposable approval"], check=True)
    commit = sp.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    policy.update(
        issuedAt=stamp,
        expiresAt=(now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        approvalCommit=commit,
    )
    path = enroll / "policy.dsse.json"
    path.write_bytes(signed(key, "application/vnd.perfeng.policy.v1+json", policy))
    refreshed = resolve_approval(enroll, digest)
    (local / "approval-membership.json").write_bytes(refreshed.membership_bytes)
    (local / "approval.dsse.json").write_bytes(refreshed.approval_bytes)
    expired = signed(
        key, "application/vnd.perfeng.policy.v1+json", {**policy, "expiresAt": stamp}
    )
    return local, enroll, digest, graph, expired


def invoke(*args, cwd, env=None, good=True):
    result = sp.run(
        [sys.executable, "-m", "handoff", *args],
        cwd=cwd,
        env={**os.environ, **(env or {})},
        stdin=sp.DEVNULL,
        capture_output=True,
        timeout=120,
    )
    if good:
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)
    return result


def lost_ack_bin(target, tmp):
    path = tmp / "lost-ack"
    path.mkdir()
    shim = path / "kubectl"
    shim.write_text(f"""#!{sys.executable}
import os, signal, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
real = {target.kubectl!r}
if '--patch-file=/dev/stdin' not in args:
    os.execv(real, [real, *args])
reply = subprocess.run([real, *args], input=sys.stdin.buffer.read(), capture_output=True)
Path({str(path / "accepted")!r}).write_bytes(reply.stdout if reply.returncode == 0 else reply.stderr)
if reply.returncode == 0:
    os.kill(os.getppid(), signal.SIGKILL)
sys.exit(reply.returncode)
""")
    shim.chmod(0o700)
    return path


def events(target, tools):
    # The control-plane audit log is continuous and includes rejected requests.
    raw = sp.check_output(
        [
            tools.docker,
            "exec",
            target.node,
            "cat",
            "/var/log/perfeng-audit/audit.log",
        ],
        env=tools.docker_env,
        timeout=20,
    )
    return [json.loads(line) for line in raw.splitlines()]


def sync_count(audit, uid):
    return sum(
        e.get("stage") == "ResponseComplete"
        and e.get("verb") == "patch"
        and e["user"].get("uid") == uid
        and e.get("objectRef", {}).get("resource") == "applications"
        for e in audit
    )


def audit_window(before, after, *, namespaces):
    ids = {e["auditID"] for e in before}
    new = [
        e
        for e in after
        if e["auditID"] not in ids and e.get("stage") == "ResponseComplete"
    ]
    assert {e["auditID"] for e in after}.issuperset(ids), "audit window was truncated"
    relevant = [
        e
        for e in new
        if e.get("objectRef", {}).get("namespace") in namespaces
        and e["objectRef"].get("resource") in {"jobs", "pods", "configmaps"}
        and e.get("verb") in {"create", "patch", "update", "delete", "deletecollection"}
    ]
    ca_publication = [
        e
        for e in relevant
        if e["objectRef"].get("resource") == "configmaps"
        and e["objectRef"].get("name") == "kube-root-ca.crt"
        and e["user"].get("username")
        == "system:serviceaccount:kube-system:root-ca-cert-publisher"
        and e.get("verb") == "create"
        and e.get("responseStatus", {}).get("code") == 201
    ]
    assert {e["objectRef"]["namespace"] for e in ca_publication} == namespaces
    assert len(ca_publication) == len(relevant) == len(namespaces), [
        e.get("objectRef") for e in relevant if e not in ca_publication
    ]


def install_hold(target, tmp, args, graph):
    project = json.loads(
        target.run(
            "create", "-f", "-", "-o", "json", data=encode(project_for(graph.root))
        ).stdout
    )
    hold = ["preview-root", *args, "--hold-project-uid", project["metadata"]["uid"]]
    report = invoke(*hold, cwd=tmp)
    target.run("create", "-f", "-", data=encode(report["admission"]))
    wait_policy(
        target, "perfeng-checkout-hold-applications", "perfeng-checkout-hold-namespaces"
    )
    target.run("create", "-f", CHECKOUT_MANIFESTS / "access.yaml")
    target.run(
        "create",
        "-f",
        CHECKOUT_MANIFESTS / "root-creator.yaml",
        "-f",
        CHECKOUT_MANIFESTS / "root-create-target-identity-read.yaml",
    )
    target.run("create", "-f", CHECKOUT_MANIFESTS / "root-sync-writer.yaml")
    writer = target.obj("get", "sa", "checkout-root-creator", "-n", "argocd")
    transition = invoke(
        *hold, "--create-writer-uid", writer["metadata"]["uid"], cwd=tmp
    )
    create_policy = transition["replaceApplicationPolicy"]
    target.run("replace", "-f", "-", data=encode(create_policy))
    wait_policy(target, "perfeng-checkout-hold-applications")
    target.run("create", "-f", CHECKOUT_MANIFESTS / "root-create-grant.yaml")
    grant = private(tmp / "create.json", encode(create_policy))
    created = invoke(
        "create-root",
        *args,
        "--authorization",
        grant,
        "--writer-kubeconfig",
        target.actor_config(tmp, "checkout-root-creator", duration="20m"),
        cwd=tmp,
    )
    assert created["sync"] == "held" and created["submission"] == "acknowledged"
    return grant, created


@contextmanager
def argo_fixture(target, tmp, suffix):
    for file, cm in (
        ("argocd-accounts.json", "argocd-cm"),
        ("argocd-rbac.json", "argocd-rbac-cm"),
    ):
        target.run(
            "-n",
            "argocd",
            "patch",
            "cm",
            cm,
            "--type=merge",
            "--patch-file",
            CHECKOUT_ARGO_PATCHES / file,
        )
    proc = sp.Popen(
        target.command(
            "-n",
            "argocd",
            "port-forward",
            "svc/argocd-server",
            ":443",
            "--address",
            "127.0.0.1",
        ),
        stdout=sp.PIPE,
        stderr=sp.PIPE,
    )
    try:
        line = proc.stdout.readline().decode().strip()
        assert line.startswith("Forwarding from 127.0.0.1:"), (line, proc.poll())
        port = int(line.split()[2].rsplit(":", 1)[1])
        cert = tmp / "argo.crt"
        cert.write_bytes(
            b64decode(
                target.run(
                    "-n",
                    "argocd",
                    "get",
                    "secret",
                    "argocd-secret",
                    "-o",
                    "jsonpath={.data.tls\\.crt}",
                ).stdout,
                validate=True,
            )
        )
        password = b64decode(
            target.run(
                "-n",
                "argocd",
                "get",
                "secret",
                "argocd-initial-admin-secret",
                "-o",
                "jsonpath={.data.password}",
            ).stdout,
            validate=True,
        ).decode()
        tls = ssl.create_default_context(cafile=str(cert))

        def api(method, route, *, token=None, body=None):
            client = http.client.HTTPSConnection(
                "localhost", port, context=tls, timeout=12
            )
            try:
                headers = {"Content-Type": "application/json"}
                if token:
                    headers["Authorization"] = "Bearer " + token
                client.request(
                    method, route, body=encode(body) if body else None, headers=headers
                )
                response = client.getresponse()
                content = response.read()
                return response.status, json.loads(content) if content else {}
            finally:
                client.close()

        status, session = api(
            "POST", "/api/v1/session", body={"username": "admin", "password": password}
        )
        assert status == 200
        tokens = {}
        for role in ("checkout-installer", "checkout-v1"):
            status, response = api(
                "POST",
                f"/api/v1/account/{role}/token",
                token=session["token"],
                body={"id": f"issue-83-{suffix}", "expiresIn": 600},
            )
            assert status == 200
            tokens[role] = response["token"]
        yield api, tokens, cert, port
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def prove_denials(target, argocd, tmp, root, children, suffix):
    with argo_fixture(target, tmp, suffix) as (api, tokens, cert, port):
        for role, token in tokens.items():
            config = target.actor_config(tmp, role, duration="20m")
            for name in [root, *children]:
                status, _ = api("GET", f"/api/v1/applications/{name}", token=token)
                assert status == 200
                status, _ = api(
                    "POST",
                    f"/api/v1/applications/{name}/sync",
                    token=token,
                    body={"name": name, "dryRun": True},
                )
                assert status == 403
                status, _ = api(
                    "POST",
                    f"/api/v1/applications/{name}/sync",
                    token=token,
                    body={
                        "name": name,
                        "dryRun": True,
                        "manifests": [
                            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: refused-override\n"
                        ],
                    },
                )
                assert status == 403
                permission = sp.run(
                    [
                        argocd,
                        "--config",
                        tmp / "argo-cli",
                        "--server",
                        f"localhost:{port}",
                        "--server-crt",
                        cert,
                        "--grpc-web",
                        "account",
                        "can-i",
                        "override",
                        "applications",
                        f"perfeng-checkout-439/{name}",
                    ],
                    env=target.argocd_environment(token),
                    capture_output=True,
                    timeout=20,
                )
                assert permission.stdout.strip() == b"no", (
                    permission.stdout,
                    permission.stderr,
                )
                denied = target.run(
                    "-n",
                    "argocd",
                    "patch",
                    "app",
                    name,
                    "--type=merge",
                    "-p",
                    '{"operation":{"sync":{}}}',
                    config=config,
                    check=False,
                )
                assert denied.returncode and b"Forbidden" in denied.stderr


def test_disposable_root_sync(tmp_path, sync_lab):
    target, tools = sync_lab.target, sync_lab.tools
    for workload in (
        "deployment/argocd-server",
        "deployment/argocd-repo-server",
        "statefulset/argocd-application-controller",
    ):
        target.run("-n", "argocd", "rollout", "status", workload, "--timeout=110s")
    assert not target.obj("get", "applications", "-A")["items"]
    local, enroll, digest, graph, expired = disposable_approval(
        tmp_path, sync_lab.retained, sync_lab.trusted_root, tools.cosign
    )
    root = graph.root["metadata"]["name"]
    members = [json.loads(value) for value in graph.enrollment.values()]
    namespaces = {m["metadata"]["name"] for m in members if m["kind"] == "Namespace"}
    children = {m["metadata"]["name"] for m in members if m["kind"] == "Application"}
    assert (len(namespaces), len(children)) == (3, 7)
    reg = private(
        tmp_path / "registration.json",
        encode(
            {
                "schemaVersion": 1,
                "kubeconfig": str(target.kubeconfig),
                "context": target.context,
                "kubeSystemUid": target.cluster_uid(),
            }
        ),
    )
    args = [local, digest, "--registration", reg, "--checkout-enrollment", enroll]
    # The shipped read-only command verifies the retained proof, the trust
    # root and the Cosign checksum before project creation can run.
    invoke("preview-root", *args, cwd=tmp_path)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    stage = invoke(
        "verify-stage", *args, "--stage", "root", "--evidence", evidence, cwd=tmp_path
    )
    assert stage["eligible"] and all(r["status"] == "future" for r in stage["rows"])
    baseline = events(target, tools)
    assert baseline and any(
        e.get("objectRef", {}).get("resource") == "pods" for e in baseline
    )
    grant, created = install_hold(target, tmp_path, args, graph)
    prove_denials(target, tools.argocd, tmp_path, root, [], "held")
    vertex = target.obj("get", "sa", "checkout-root-sync", "-n", "argocd")["metadata"][
        "uid"
    ]
    sync_args = [*args, "--evidence", evidence, "--create-authorization", grant]
    plan = invoke("preview-root-sync", *sync_args, "--writer-uid", vertex, cwd=tmp_path)
    authorized = private(
        tmp_path / "reviewed-sync.json", encode(plan["replacePolicies"])
    )
    target.run("replace", "-f", authorized)
    wait_policy(
        target, "perfeng-checkout-hold-applications", "perfeng-checkout-hold-namespaces"
    )
    target.run(
        "create",
        "-f",
        CHECKOUT_MANIFESTS / "root-sync-grant.yaml",
        "-f",
        CHECKOUT_MANIFESTS / "root-sync-target-identity-read.yaml",
    )
    writer = target.actor_config(tmp_path, "checkout-root-sync", duration="20m")
    command = [
        "sync-root",
        *sync_args,
        "--authorization",
        authorized,
        "--writer-kubeconfig",
        writer,
    ]
    policy = enroll / "policy.dsse.json"
    current = policy.read_bytes()
    policy.write_bytes(expired)
    stale = invoke(*command, cwd=tmp_path, good=False)
    assert stale.returncode == 1 and b"freshness" in stale.stderr, stale.stderr
    assert sync_count(events(target, tools), vertex) == 0
    policy.write_bytes(current)
    lost_path = lost_ack_bin(target, tmp_path)
    lost = invoke(
        *command,
        cwd=tmp_path,
        env={"PATH": str(lost_path) + os.pathsep + os.environ["PATH"]},
        good=False,
    )
    assert lost.returncode == -9, (lost.stderr, (lost_path / "accepted").read_bytes())
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    recovered = invoke(*command, cwd=fresh)
    assert recovered["rootUid"] == created["rootUid"]
    assert recovered["operation"] == plan["operation"]["info"][0]
    assert recovered["submission"] == "none" and recovered["foundationSync"] == "held"
    assert {m["name"] for m in recovered["members"]} == children | namespaces
    assert not list(fresh.iterdir())
    prove_denials(target, tools.argocd, tmp_path, root, sorted(children), "reconciled")
    final = events(target, tools)
    assert sync_count(final, vertex) == 1
    audit_window(baseline, final, namespaces=namespaces)
    assert len(target.obj("get", "applications", "-A")["items"]) == 8
    print(
        json.dumps(
            {
                "releasedDescriptor": digest,
                "clusterUid": stage["targetUid"],
                "rootUid": created["rootUid"],
                "operation": recovered["operation"]["value"],
                "operationStartedAt": recovered["startedAt"],
                "syncRequests": 1,
                "staleRequests": 0,
                "recoveryRequests": 0,
                "children": 7,
                "namespaces": 3,
                "credentialsPrompted": 0,
                "approvalDecisions": 2,
                "kubernetesDenials": 18,
                "argoSyncDenials": 18,
                "overrideDenials": 18,
                "prematureJobsPodsOrEffects": 0,
            }
        )
    )
