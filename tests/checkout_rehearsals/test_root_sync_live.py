"""Opt-in disposable rehearsal using the retained checkout and native Argo controller."""

from base64 import b64decode, b64encode
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import os
import re
import shutil
import signal
import subprocess as sp

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from checkout_fixtures import CHECKOUT_MANIFESTS, project_for, signed
from handoff import Refused
from handoff.canonical_json import encode, parse_json
from handoff.oci_release import verified_checkout
from handoff.trust import resolve_approval

from .argo import argo_accounts, require_sync_denial
from .interception import Interception
from .support import (
    APP_HOLD,
    APPLICATIONS,
    NAMESPACE_HOLD,
    HandoffCLI,
    kubernetes_api,
    require_denial,
    wait_policy,
)


pytestmark = pytest.mark.integration


def private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)
    return path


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
    except (OSError, KeyError, TypeError, ValueError, Refused):
        pytest.fail("retained checkout inputs are invalid", pytrace=False)
    if receipt != {
        "descriptor": os.environ.get("PERFENG_ROOT_SYNC_DESCRIPTOR"),
        "bundle": os.environ.get("PERFENG_ROOT_SYNC_BUNDLE"),
    }:
        pytest.fail(
            "retained receipt differs from the reviewed checkout selection",
            pytrace=False,
        )
    try:
        graph, _ = verified_checkout(
            retained / "layout", receipt["descriptor"], receipt["bundle"]
        )
    except (OSError, Refused):
        pytest.fail(
            "retained OCI layout differs from the reviewed descriptor or bundle",
            pytrace=False,
        )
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
    """Copy only the verified layout and issue separate lab evidence."""
    trusted, package, digest, policy, approved, graph = sync_inputs(
        retained, trusted_root
    )
    key = Ed25519PrivateKey.generate()
    enroll = tmp / "enrollment"
    local = tmp / "received"
    enroll.mkdir(mode=0o700)
    local.mkdir(mode=0o700)
    shutil.copytree(retained / "layout", local / "layout", symlinks=True)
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
    git_env = {
        "PATH": os.defpath,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    sp.run([*git, "init", "-q", "--template="], check=True, env=git_env)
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
    sp.run([*git, "add", "."], check=True, env=git_env)
    sp.run([*git, "commit", "-qm", "disposable approval"], check=True, env=git_env)
    commit = sp.check_output(
        [*git, "rev-parse", "HEAD"], text=True, env=git_env
    ).strip()
    policy.update(
        issuedAt=stamp,
        expiresAt=(now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        approvalCommit=commit,
    )
    path = enroll / "policy.dsse.json"
    path.write_bytes(signed(key, "application/vnd.perfeng.policy.v1+json", policy))
    refreshed = resolve_approval(enroll, digest)
    (local / "receipt.json").write_bytes(
        encode({"descriptor": refreshed.descriptor, "bundle": refreshed.bundle})
    )
    (local / "policy.dsse.json").write_bytes(refreshed.policy_bytes)
    (local / "approval-membership.json").write_bytes(refreshed.membership_bytes)
    (local / "approval.dsse.json").write_bytes(refreshed.approval_bytes)
    expired = signed(
        key, "application/vnd.perfeng.policy.v1+json", {**policy, "expiresAt": stamp}
    )
    return local, enroll, digest, graph, expired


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


def writer_patches(audit, uid):
    return [
        event
        for event in audit
        if event.get("stage") == "ResponseComplete"
        and event.get("verb") == "patch"
        and event["user"].get("uid") == uid
        and event.get("objectRef", {}).get("resource") == "applications"
    ]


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


def install_hold(target, tmp, cli, args, graph):
    project = json.loads(
        target.run(
            "create", "-f", "-", "-o", "json", data=encode(project_for(graph.root))
        ).stdout
    )
    hold = ["preview-root", *args, "--hold-project-uid", project["metadata"]["uid"]]
    report = cli.json(*hold, cwd=tmp)
    target.run("create", "-f", "-", data=encode(report["admission"]))
    wait_policy(target, APP_HOLD, NAMESPACE_HOLD)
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
    transition = cli.json(
        *hold, "--create-writer-uid", writer["metadata"]["uid"], cwd=tmp
    )
    create_policy = transition["replaceApplicationPolicy"]
    target.run("replace", "-f", "-", data=encode(create_policy))
    wait_policy(target, APP_HOLD)
    target.run("create", "-f", CHECKOUT_MANIFESTS / "root-create-grant.yaml")
    grant = private(tmp / "create.json", encode(create_policy))
    created = cli.json(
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


def protected_applications(target):
    return {
        a["metadata"]["name"]: (
            a["metadata"]["uid"],
            a["metadata"].get("ownerReferences"),
            a["spec"],
            a.get("operation"),
            a.get("status", {}).get("operationState"),
        )
        for a in target.obj("get", "applications", "-A")["items"]
    }


def prove_denials(target, argocd, tmp, root, children, suffix):
    expected = protected_applications(target)
    results = {"argoSync": 0, "argoOverride": 0, "rbac": 0, "admission": 0}
    evidence = {}
    with argo_accounts(target, tmp, f"issue-92-{suffix}") as (api, tokens, cert, port):
        for role, token in tokens.items():
            config = target.actor_config(tmp, role, duration="20m")
            with kubernetes_api(target, config=config) as kube:
                for name in [root, *children]:
                    require_sync_denial(api, name, token)
                    results["argoSync"] += 1
                    require_sync_denial(
                        api,
                        name,
                        token,
                        manifests=[
                            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: refused-override\n"
                        ],
                    )
                    require_override_denial(
                        target, argocd, tmp, cert, port, name, token
                    )
                    results["argoOverride"] += 1
                    label = f"{role} patch {name}"
                    authorization = kube.rbac_evidence(role, "patch", name=name)
                    evidence[label] = require_denial(
                        kube.patch_operation(name), label, authorization=authorization
                    )
                    results["rbac"] += 1
    with kubernetes_api(target) as kube:
        for name in [root, *children]:
            label = f"hold for {name}"
            evidence[label] = require_denial(
                kube.patch_operation(name, dry=True), label, policy=APP_HOLD
            )
            results["admission"] += 1
    assert protected_applications(target) == expected, (
        "denied requests changed protected Applications"
    )
    return {**results, "kubernetesEvidence": evidence}


def require_override_denial(target, argocd, tmp, cert, port, name, token):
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
    assert permission.returncode == 0 and permission.stdout.strip() == b"no", (
        f"Argo did not deny override for {name}"
    )


def interrupted_sync(
    target, tools, tmp, cli, command, writer, vertex, root, operation, root_uid
):
    request = [
        "patch",
        "applications.argoproj.io",
        root,
        "--namespace",
        "argocd",
        "--type=json",
        "--patch-file=/dev/stdin",
        "-o",
        "name",
    ]
    reviewed = [
        {"op": "test", "path": "/metadata/uid", "value": root_uid},
        {"op": "test", "path": "/metadata/resourceVersion", "value": None},
        {"op": "add", "path": "/operation", "value": operation},
    ]
    lost = Interception(
        tmp / "lost-sync", target, writer, (request, reviewed), mode="lose"
    )
    with cli.start(*command, cwd=tmp, intercept=lost) as failure:
        original = lost.wait(failure, accepted=True)
        cli.interrupt(failure)
        stdout, _ = failure.communicate(timeout=20)
        assert original["acknowledgementHeld"] and original["kubectlExit"] == 0
        assert failure.returncode == -signal.SIGKILL and not stdout
    accepted = target.obj("get", "app", root, "-n", "argocd")
    uid = accepted["metadata"]["uid"]
    active = accepted.get("operation") or accepted.get("status", {}).get(
        "operationState", {}
    ).get("operation")
    if active != operation:
        raise AssertionError("the server did not retain the intercepted Argo operation")
    assert uid == root_uid
    verify_sync_patch(original["body"], uid, operation)
    (event,) = writer_patches(events(target, tools), vertex)
    ref = event["objectRef"]
    assert (ref["namespace"], ref["name"], event["responseStatus"]["code"]) == (
        "argocd",
        root,
        200,
    )
    fresh = tmp / "fresh"
    fresh.mkdir(mode=0o700)
    recovery = Interception(
        tmp / "sync-recovery", target, writer, (request, reviewed), mode="block"
    )
    recovered = cli.json(*command, cwd=fresh, intercept=recovery)
    assert len(recovery.records()) == 0
    assert [
        entry["auditID"] for entry in writer_patches(events(target, tools), vertex)
    ] == [event["auditID"]]
    assert not list(fresh.iterdir())
    return recovered, {
        "method": "PATCH",
        "path": f"{APPLICATIONS}/{root}",
        "bodySha256": original["bodySha256"],
        "acceptedStatus": 200,
        "auditId": event["auditID"],
        "acknowledgementLost": True,
        "freshRecovery": len(recovery.records()),
    }


def verify_sync_patch(patch, uid, operation):
    if len(patch) != 3:
        raise AssertionError(
            "intercepted sync patch must contain two preconditions and one operation"
        )
    version = patch[1].get("value")
    expected = [
        {"op": "test", "path": "/metadata/uid", "value": uid},
        {"op": "test", "path": "/metadata/resourceVersion", "value": version},
        {"op": "add", "path": "/operation", "value": operation},
    ]
    if not isinstance(version, str) or not version or patch != expected:
        raise AssertionError(
            "intercepted sync patch differed from the reviewed native operation"
        )


def test_disposable_root_sync(tmp_path, sync_lab):
    target, tools = sync_lab.target, sync_lab.tools
    cli = HandoffCLI()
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
    # The CLI revalidates the copied bytes, pinned Cosign and lab approval
    # before the rehearsal can create the project.
    cli.json("preview-root", *args, cwd=tmp_path)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    stage = cli.json(
        "verify-stage", *args, "--stage", "root", "--evidence", evidence, cwd=tmp_path
    )
    assert stage["eligible"] and all(r["status"] == "future" for r in stage["rows"])
    baseline = events(target, tools)
    assert baseline and any(
        e.get("objectRef", {}).get("resource") == "pods" for e in baseline
    )
    grant, created = install_hold(target, tmp_path, cli, args, graph)
    held_denials = prove_denials(target, tools.argocd, tmp_path, root, [], "held")
    vertex = target.obj("get", "sa", "checkout-root-sync", "-n", "argocd")["metadata"][
        "uid"
    ]
    sync_args = [*args, "--evidence", evidence, "--create-authorization", grant]
    plan = cli.json(
        "preview-root-sync", *sync_args, "--writer-uid", vertex, cwd=tmp_path
    )
    authorized = private(
        tmp_path / "reviewed-sync.json", encode(plan["replacePolicies"])
    )
    target.run("replace", "-f", authorized)
    wait_policy(target, APP_HOLD, NAMESPACE_HOLD)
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
    stale = cli.run(*command, cwd=tmp_path)
    assert (
        stale.returncode == 1 and not stale.stdout and b"freshness" in stale.stderr
    ), stale.stderr
    stale_requests = len(writer_patches(events(target, tools), vertex))
    assert stale_requests == 0
    policy.write_bytes(current)
    recovered, attempt = interrupted_sync(
        target,
        tools,
        tmp_path,
        cli,
        command,
        writer,
        vertex,
        root,
        plan["operation"],
        created["rootUid"],
    )
    assert recovered["rootUid"] == created["rootUid"]
    assert recovered["operation"] == plan["operation"]["info"][0]
    assert recovered["submission"] == "none" and recovered["foundationSync"] == "held"
    assert {m["name"] for m in recovered["members"]} == children | namespaces
    reconciled_denials = prove_denials(
        target, tools.argocd, tmp_path, root, sorted(children), "reconciled"
    )
    final = events(target, tools)
    sync_requests = len(writer_patches(final, vertex))
    assert sync_requests == 1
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
                "syncRequests": sync_requests,
                "staleRequests": stale_requests,
                "recoveryRequests": attempt["freshRecovery"],
                "interceptedRequest": attempt,
                "children": 7,
                "namespaces": 3,
                "credentialsPrompted": 0,
                "approvalDecisions": 2,
                "kubernetesRbacDenials": {
                    "status": "403 Forbidden",
                    "checks": held_denials["rbac"] + reconciled_denials["rbac"],
                },
                "kubernetesAdmissionDenials": {
                    "status": "422 Invalid",
                    "checks": held_denials["admission"]
                    + reconciled_denials["admission"],
                },
                "kubernetesEvidence": {
                    "held": held_denials["kubernetesEvidence"],
                    "reconciled": reconciled_denials["kubernetesEvidence"],
                },
                "argoSyncDenials": held_denials["argoSync"]
                + reconciled_denials["argoSync"],
                "overrideDenials": held_denials["argoOverride"]
                + reconciled_denials["argoOverride"],
                "prematureJobsPodsOrEffects": 0,
            }
        )
    )
