"""Opt-in end-to-end checks on two fresh local kind clusters. See installer procedure."""

from contextlib import ExitStack
from dataclasses import replace
import copy
import json
from pathlib import Path
import re
import shutil
import signal

import pytest

from checkout_fixtures import CHECKOUT_MANIFESTS, native_owner, project_for
from handoff.canonical_json import encode
from handoff.oci_release import verified_checkout

from .argo import argo_accounts, require_sync_denial
from .interception import Interception
from .support import (
    APP_HOLD,
    APPLICATIONS,
    NAMESPACE_HOLD,
    acquire_create_fixture,
    kubernetes_api,
    require_denial,
    wait_policy,
)

pytestmark = pytest.mark.integration


def site_file(path, config):
    path.write_bytes(encode(config))
    path.chmod(0o600)
    return path


def test_disposable(tmp_path, monkeypatch, create_lab):
    target, _, tools = create_lab
    assert not target.obj("get", "applications", "-A")["items"]
    namespaces_before = {
        n["metadata"]["name"] for n in target.obj("get", "namespaces")["items"]
    }
    tmp_path.chmod(0o700)
    cli, directory, descriptor = acquire_create_fixture(
        tmp_path, monkeypatch, tools.cosign
    )
    receipt = json.loads((directory / "receipt.json").read_bytes())
    graph, _ = verified_checkout(
        directory / "layout", receipt["descriptor"], receipt["bundle"]
    )
    root = graph.root
    child = next(
        json.loads(v)
        for v in graph.enrollment.values()
        if json.loads(v)["kind"] == "Application"
    )
    target_uid = target.cluster_uid()
    project = json.loads(
        target.run(
            "create", "-f", "-", "-o", "json", data=encode(project_for(root))
        ).stdout
    )
    uid = project["metadata"]["uid"]
    reg = site_file(
        tmp_path / "registration.json",
        {
            "schemaVersion": 1,
            "kubeconfig": str(target.kubeconfig),
            "context": target.context,
            "kubeSystemUid": target_uid,
        },
    )
    args = [
        str(directory),
        descriptor,
        "--registration",
        str(reg),
        "--checkout-enrollment",
        str(tmp_path),
    ]

    held = ["preview-root", *args, "--hold-project-uid", uid]
    result = cli.json(*held, cwd=tmp_path)
    admission = result["admission"]
    assert not target.obj("get", "applications", "-A")["items"]
    target.run("create", "-f", "-", data=encode(admission))
    wait_policy(target, APP_HOLD, NAMESPACE_HOLD)
    target.run(
        "apply",
        "-f",
        CHECKOUT_MANIFESTS / "access.yaml",
        "-f",
        CHECKOUT_MANIFESTS / "root-creator.yaml",
        "-f",
        CHECKOUT_MANIFESTS / "root-create-target-identity-read.yaml",
    )
    sa = target.obj("-n", "argocd", "get", "sa", "checkout-root-creator")
    transition = cli.json(
        *held, "--create-writer-uid", sa["metadata"]["uid"], cwd=tmp_path
    )
    assert not target.obj("get", "applications", "-A")["items"]
    grant = site_file(tmp_path / "grant.json", transition["replaceApplicationPolicy"])
    correct = copy.deepcopy(root)
    correct["metadata"]["ownerReferences"] = [native_owner(sa["metadata"]["uid"])]
    writer = target.actor_config(tmp_path, "checkout-root-creator", duration="30m")
    old_writer = target.actor_config(tmp_path, "checkout-writer", duration="30m")
    controller = target.actor_config(
        tmp_path, "argocd-application-controller", duration="30m"
    )
    run = ["create-root", *args, "--authorization", str(grant), "--writer-kubeconfig"]
    not_granted = cli.run(*run, writer, cwd=tmp_path)
    assert not_granted.returncode == 1 and b"checkout guard" in not_granted.stderr, (
        not_granted.stderr
    )
    target.run(
        "replace", "-f", "-", data=encode(transition["replaceApplicationPolicy"])
    )
    wait_policy(target, APP_HOLD)
    target.run("create", "-f", CHECKOUT_MANIFESTS / "root-create-grant.yaml")
    alternate = cli.run(*run, target.kubeconfig, cwd=tmp_path)
    assert alternate.returncode == 1
    denials = check_controls(
        target, tmp_path, root, child, correct, writer, old_writer, controller
    )
    assert cli.run(*run, old_writer, cwd=tmp_path).returncode == 1
    policy = tmp_path / "policy.dsse.json"
    current = policy.read_bytes()
    policy.write_bytes((tmp_path / "expired-policy.dsse.json").read_bytes())
    stale = cli.run(*run, writer, cwd=tmp_path)
    assert stale.returncode == 1 and b"freshness" in stale.stderr, stale.stderr
    policy.write_bytes(current)
    assert not target.obj("get", "applications", "-A")["items"]
    effect_uid, attempts = interrupted_create(
        target, tmp_path, cli, descriptor, writer, correct
    )
    name = root["metadata"]["name"]
    with argo_accounts(target, tmp_path, "issue-92-create") as (api, tokens, _, _):
        sync_denials = {
            role: require_sync_denial(api, name, token)
            for role, token in tokens.items()
        }
    with kubernetes_api(target) as api:
        sync_hold = require_denial(
            api.patch_operation(name), "held root patch", policy=APP_HOLD
        )
    final = target.obj("get", "applications", "-A")["items"]
    assert len(final) == 1 and final[0]["metadata"]["uid"] == effect_uid
    assert (
        final[0]["metadata"]["ownerReferences"]
        == correct["metadata"]["ownerReferences"]
    )
    assert (
        final[0]["spec"] == root["spec"]
        and not final[0].get("operation")
        and not final[0].get("status", {}).get("operationState")
    )
    assert {
        n["metadata"]["name"] for n in target.obj("get", "namespaces")["items"]
    } == namespaces_before
    print(
        json.dumps(
            {
                "clusterUid": target_uid,
                "projectUid": uid,
                "rootUid": effect_uid,
                "attempts": attempts,
                "applications": len(final),
                "childApplications": 0,
                "newNamespaces": 0,
                "argoSyncDenials": sync_denials,
                "kubernetesDenials": {**denials, "heldRootPatch": sync_hold},
                "operation": False,
            }
        )
    )


def check_controls(target, tmp, root, child, correct, writer, old_writer, controller):
    with (
        kubernetes_api(target, config=old_writer) as old_api,
        kubernetes_api(target, config=writer) as creator_api,
        kubernetes_api(target, config=controller) as controller_api,
    ):
        assert old_api.create(root, dry=True)[0] == 201
        assert controller_api.create(child, dry=True)[0] == 201
        guarded = {
            "legacyPersistRoot": old_api.create(correct),
            "creatorWithoutOwner": creator_api.create(root),
            "creatorChild": creator_api.create(child),
            "controllerPersistChild": controller_api.create(child),
            "controllerDryRunRoot": controller_api.create(root, dry=True),
            "legacyDryRunChild": old_api.create(child, dry=True),
        }
        denials = {
            label: require_denial(reply, label, policy=APP_HOLD)
            for label, reply in guarded.items()
        }
        denials.update(graph_denials(controller_api, child))
    for name in ("checkout-installer", "checkout-v1"):
        with kubernetes_api(
            target, config=target.actor_config(tmp, name, duration="30m")
        ) as api:
            authorization = api.rbac_evidence(name, "create")
            denials[name] = require_denial(
                api.create(root), name, authorization=authorization
            )
    assert not target.obj("get", "applications", "-A")["items"]
    return denials


def graph_denials(api, child):
    bad_namespace = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": "checkout-fourth"},
    }
    label = "unexpectedNamespace"
    denials = {
        label: require_denial(
            api.create(bad_namespace, dry=True), label, policy=NAMESPACE_HOLD
        )
    }
    changes = [
        ("childName", "metadata", {"name": "renamed-child"}),
        (
            "childRevision",
            "spec",
            {
                "source": {
                    **child["spec"]["source"],
                    "targetRevision": "sha256:" + "0" * 64,
                }
            },
        ),
        (
            "childPath",
            "spec",
            {"source": {**child["spec"]["source"], "path": "changed"}},
        ),
        ("childProject", "spec", {"project": "default"}),
        ("childAutomated", "spec", {"syncPolicy": {"automated": {"enabled": True}}}),
        ("childPrune", "spec", {"syncPolicy": {"automated": {"prune": True}}}),
    ]
    for label, component, change in changes:
        altered = {**child, component: {**child[component], **change}}
        denials[label] = require_denial(
            api.create(altered, dry=True), label, policy=APP_HOLD
        )
    return denials


def create_counts(target):
    counts = {}
    for metric in target.run("get", "--raw", "/metrics").stdout.decode().splitlines():
        if not metric.startswith("apiserver_request_total{"):
            continue
        labels, value = metric.rsplit("}", 1)
        if all(
            label in labels
            for label in (
                'group="argoproj.io"',
                'resource="applications"',
                'verb="POST"',
            )
        ):
            code = re.search(r'code="([0-9]+)"', labels)[1]
            counts[code] = counts.get(code, 0) + int(float(value))
    return counts


def create_process_inputs(target, tmp, descriptor, writer, index):
    # Each invocation runs from an empty directory with separately retained inputs.
    inputs = tmp / f"inputs-{index}"
    inputs.mkdir(mode=0o700)
    cwd = tmp / f"cwd-{index}"
    cwd.mkdir(mode=0o700)
    received = shutil.copytree(tmp / "received", inputs / "received")
    for name in (
        "enrollment.json",
        "policy.dsse.json",
        "trusted-root.json",
        "grant.json",
    ):
        shutil.copyfile(tmp / name, inputs / name)
    (inputs / "cosign-linux-amd64").symlink_to((tmp / "cosign-linux-amd64").resolve())
    observation = shutil.copyfile(target.kubeconfig, inputs / "observer.kubeconfig")
    observation.chmod(0o600)
    registered = json.loads((tmp / "registration.json").read_bytes())
    registration = site_file(
        inputs / "registration.json", {**registered, "kubeconfig": str(observation)}
    )
    credential = Path(shutil.copyfile(writer, inputs / "writer.kubeconfig"))
    credential.chmod(0o600)
    return (
        cwd,
        credential,
        observation,
        [
            "create-root",
            received,
            descriptor,
            "--registration",
            registration,
            "--checkout-enrollment",
            inputs,
            "--authorization",
            inputs / "grant.json",
            "--writer-kubeconfig",
            credential,
        ],
    )


def interrupted_create(target, tmp, cli, descriptor, writer, root):
    request = ["create", "--raw", APPLICATIONS, "-f", "-"]
    before = create_counts(target)
    attempts = []
    for name, mode in (
        ("lost", "pause-and-lose"),
        ("competing", "pause"),
        ("recovery", "block"),
    ):
        cwd, credential, observer, command = create_process_inputs(
            target, tmp, descriptor, writer, name
        )
        interceptor = Interception(
            tmp / name,
            replace(target, kubeconfig=observer),
            credential,
            (request, root),
            mode=mode,
        )
        attempts.append((interceptor, cwd, command))
    (
        (lost, first_cwd, first_command),
        (race, second_cwd, second_command),
        (fresh, fresh_cwd, command),
    ) = attempts
    with ExitStack() as processes:
        first = processes.enter_context(
            cli.start(*first_command, cwd=first_cwd, intercept=lost)
        )
        second = processes.enter_context(
            cli.start(*second_command, cwd=second_cwd, intercept=race)
        )
        lost.wait(first)
        race.wait(second)
        lost.release()
        original = lost.wait(first, accepted=True)
        cli.interrupt(first)
        lost_stdout, _ = first.communicate(timeout=20)
        assert first.returncode == -signal.SIGKILL and not lost_stdout
        assert original["acknowledgementHeld"] and original["kubectlExit"] == 0
        if encode(original["body"]) != encode(root):
            raise AssertionError("intercepted CREATE differed from the reviewed root")
        name = root["metadata"]["name"]
        committed = target.obj("get", "app", name, "-n", "argocd")
        uid = committed["metadata"]["uid"]
        assert original["acceptedUid"] == uid
        race.release()
        competed, error = second.communicate(timeout=20)
        assert second.returncode == 0, error
        assert json.loads(competed)["rootUid"] == uid
        competitor = race.single_request()
        assert competitor["forwarded"] and competitor["kubectlExit"] != 0
        assert competitor["bodySha256"] == original["bodySha256"]
        assert not list(fresh_cwd.iterdir())
        before_recovery = create_counts(target)
        recovered = cli.json(*command, cwd=fresh_cwd, intercept=fresh)
        assert (recovered["rootUid"], recovered["submission"], recovered["sync"]) == (
            uid,
            "none",
            "held",
        )
        assert len(fresh.records()) == 0 and create_counts(target) == before_recovery
        assert all(not list(p.iterdir()) for p in (first_cwd, second_cwd, fresh_cwd))
    after = create_counts(target)
    delta = {code: count - before.get(code, 0) for code, count in after.items()}
    assert {code: count for code, count in delta.items() if count} == {
        "201": 1,
        "409": 1,
    }
    return uid, {
        "method": "POST",
        "path": APPLICATIONS,
        "name": name,
        "bodySha256": original["bodySha256"],
        "acceptedStatus": 201,
        "competingStatus": 409,
        "acknowledgementLost": True,
        "freshRecovery": len(fresh.records()),
        "effects": 1,
    }


def test_foreign_before_transition(tmp_path, monkeypatch, create_lab):
    _, target, tools = create_lab
    assert not target.obj("get", "applications", "-A")["items"]
    cli, directory, descriptor = acquire_create_fixture(
        tmp_path, monkeypatch, tools.cosign
    )
    receipt = json.loads((directory / "receipt.json").read_bytes())
    graph, _ = verified_checkout(
        directory / "layout", receipt["descriptor"], receipt["bundle"]
    )
    target_uid = target.cluster_uid()
    project = json.loads(
        target.run(
            "create",
            "-f",
            "-",
            "-o",
            "json",
            data=encode(project_for(graph.root)),
        ).stdout
    )
    foreign = json.loads(
        target.run("create", "-f", "-", "-o", "json", data=encode(graph.root)).stdout
    )
    assert foreign["spec"] == graph.root["spec"]
    registration = site_file(
        tmp_path / "registration.json",
        {
            "schemaVersion": 1,
            "kubeconfig": str(target.kubeconfig),
            "context": target.context,
            "kubeSystemUid": target_uid,
        },
    )
    preview = [
        "preview-root",
        str(directory),
        descriptor,
        "--registration",
        str(registration),
        "--checkout-enrollment",
        str(tmp_path),
        "--hold-project-uid",
        project["metadata"]["uid"],
    ]
    report = cli.json(*preview, cwd=tmp_path)
    assert report["root"]["observation"] == "desired-fields-match"
    target.run("create", "-f", "-", data=encode(report["admission"]))
    wait_policy(target, APP_HOLD, NAMESPACE_HOLD)
    target.run(
        "apply",
        "-f",
        CHECKOUT_MANIFESTS / "root-creator.yaml",
        "-f",
        CHECKOUT_MANIFESTS / "root-create-target-identity-read.yaml",
    )
    creator = target.obj("get", "sa", "checkout-root-creator", "-n", "argocd")[
        "metadata"
    ]["uid"]
    refused = cli.run(*preview, "--create-writer-uid", creator, cwd=tmp_path)
    assert refused.returncode == 1 and not refused.stdout
    assert b"root already exists under the hold" in refused.stderr
    (final,) = target.obj("get", "applications", "-A")["items"]
    assert final["metadata"]["uid"] == foreign["metadata"]["uid"]
    assert not final["metadata"].get("ownerReferences")
    print(
        json.dumps(
            {
                "foreignUid": final["metadata"]["uid"],
                "newEffects": 0,
                "transition": "refused",
            }
        )
    )
