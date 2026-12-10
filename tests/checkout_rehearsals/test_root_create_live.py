"""Opt-in end-to-end checks on two fresh local kind clusters. See installer procedure."""

from contextlib import closing
import base64
import copy
import json
import http.client
import ssl
import os
import re
import shutil
import subprocess as sp
import sys
import time

import pytest

from handoff.canonical_json import encode
from checkout_fixtures import (
    CHECKOUT_ARGO_PATCHES,
    CHECKOUT_MANIFESTS,
    REPO,
    acquire_fixture_checkout,
    native_owner,
    project_for,
)

pytestmark = pytest.mark.integration


def site_file(path, config):
    path.write_bytes(encode(config))
    path.chmod(0o600)
    return path


def wait_ready(target, gen=1):
    for _ in range(50):
        policy = target.obj(
            "get",
            "validatingadmissionpolicy",
            "perfeng-checkout-hold-applications",
        )
        if policy.get("status", {}).get("observedGeneration") == gen:
            assert not policy["status"]["typeChecking"].get("expressionWarnings"), (
                policy["status"]
            )
            return
        time.sleep(0.2)
    raise AssertionError(policy)


def launch_bin(target, tmp, name, mode):
    control = tmp / name
    control.mkdir()
    shim = control / "kubectl"
    shim.write_text(f"""#!{sys.executable}
import json, os, signal, subprocess, sys, time
from pathlib import Path
control = Path({str(control)!r})
args = sys.argv[1:]
real = {target.kubectl!r}
if '--raw' not in args or 'create' not in args:
    os.execv(real, [real, *args])
(control / 'ready').touch()
while not (control / 'go').exists():
    time.sleep(0.025)
result = subprocess.run([real, *args], capture_output=True)
if result.returncode == 0:
    row = {{'status': 201, 'uid': json.loads(result.stdout)['metadata']['uid']}}
else:
    row = {{'status': 'AlreadyExists' if b'AlreadyExists' in result.stderr or b'already exists' in result.stderr else 0}}
(control / 'result').write_text(json.dumps(row))
if {mode!r} == 'lose' and result.returncode == 0:
    os.kill(os.getppid(), signal.SIGKILL)
    sys.exit(1)
sys.stdout.buffer.write(result.stdout)
sys.stderr.buffer.write(result.stderr)
sys.exit(result.returncode)
""")
    shim.chmod(0o700)
    return control


def argo_controls(target, argocd, tmp, root):
    # Account tokens and configuration stay in the disposable test directory.
    for filename, cm in [
        ("argocd-accounts.json", "argocd-cm"),
        ("argocd-rbac.json", "argocd-rbac-cm"),
    ]:
        target.run(
            "-n",
            "argocd",
            "patch",
            "cm",
            cm,
            "--type=merge",
            "--patch-file",
            CHECKOUT_ARGO_PATCHES / filename,
        )
    with sp.Popen(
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
    ) as forward:
        try:
            line = forward.stdout.readline().decode().strip()
            assert line.startswith("Forwarding from 127.0.0.1:")
            port = line.split()[2].rsplit(":", 1)[1]
            config = tmp / "argocd-config"

            cert = target.run(
                "-n",
                "argocd",
                "get",
                "secret",
                "argocd-secret",
                "-o",
                "jsonpath={.data.tls\\.crt}",
            ).stdout
            public_cert = tmp / "argo-server.crt"
            public_cert.write_bytes(base64.b64decode(cert, validate=True))
            tls = ssl.create_default_context(cafile=str(public_cert))

            def argo(*args, token):
                return sp.run(
                    [
                        argocd,
                        "--config",
                        config,
                        "--server",
                        "localhost:" + port,
                        "--server-crt",
                        public_cert,
                        "--grpc-web",
                        *args,
                    ],
                    env=target.argocd_environment(token),
                    capture_output=True,
                    timeout=20,
                )

            with closing(
                http.client.HTTPSConnection(
                    "localhost", int(port), context=tls, timeout=12
                )
            ) as api:
                password = target.run(
                    "-n",
                    "argocd",
                    "get",
                    "secret",
                    "argocd-initial-admin-secret",
                    "-o",
                    "jsonpath={.data.password}",
                ).stdout
                api.request(
                    "POST",
                    "/api/v1/session",
                    body=json.dumps(
                        {
                            "username": "admin",
                            "password": base64.b64decode(
                                password, validate=True
                            ).decode(),
                        }
                    ),
                    headers={"Content-Type": "application/json"},
                )
                session = api.getresponse()
                assert session.status == 200
                admin_token = json.loads(session.read())["token"]
            for user in ("checkout-installer", "checkout-v1"):
                issued = argo(
                    "account",
                    "generate-token",
                    "--account",
                    user,
                    "--id",
                    "issue-82-disposable",
                    "--expires-in",
                    "10m",
                    token=admin_token,
                )
                assert issued.returncode == 0, issued.stderr
                token = issued.stdout.decode().strip()
                try:
                    with closing(
                        http.client.HTTPSConnection(
                            "localhost",
                            int(port),
                            context=tls,
                            timeout=12,
                        )
                    ) as api:
                        api.request(
                            "GET",
                            f"/api/v1/applications/{root}",
                            headers={"Authorization": "Bearer " + token},
                        )
                        response = api.getresponse()
                        assert (
                            response.status == 200
                            and json.loads(response.read())["metadata"]["name"] == root
                        )
                    denied = argo("app", "sync", root, "--dry-run", token=token)
                    assert (
                        denied.returncode == 20
                        and b"PermissionDenied" in denied.stderr
                        and b"applications, sync" in denied.stderr
                    ), denied.stderr
                finally:
                    assert (
                        argo(
                            "account",
                            "delete-token",
                            "--account",
                            user,
                            "issue-82-disposable",
                            token=admin_token,
                        ).returncode
                        == 0
                    )
        finally:
            forward.terminate()
    return 2


def test_disposable(tmp_path, monkeypatch, capsys, create_lab):
    target, _, tools = create_lab
    assert not target.obj("get", "applications", "-A")["items"]
    namespaces_before = {
        n["metadata"]["name"] for n in target.obj("get", "namespaces")["items"]
    }
    tmp_path.chmod(0o700)
    status, directory, descriptor = acquire_fixture_checkout(
        tmp_path, monkeypatch, cosign=tools.cosign
    )
    assert status == 0, capsys.readouterr().err
    capsys.readouterr()
    from handoff.oci_release import verified_checkout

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
    fixture_src = tmp_path / "fixture-src"
    shutil.copytree(REPO / "src/handoff", fixture_src / "handoff")
    shutil.copyfile(
        tmp_path / "policies/checkout-packages.json",
        fixture_src / "handoff/registry/checkout-packages.json",
    )
    env = {**os.environ, "PYTHONPATH": str(fixture_src)}
    args = [
        str(directory),
        descriptor,
        "--registration",
        str(reg),
        "--checkout-enrollment",
        str(tmp_path),
    ]

    def cli(*command, env=env, cwd=tmp_path):
        return sp.run(
            [sys.executable, "-m", "handoff", *command],
            env=env,
            cwd=cwd,
            capture_output=True,
            timeout=40,
        )

    held = ["preview-root", *args, "--hold-project-uid", uid]
    result = cli(*held)
    assert result.returncode == 0, result.stderr
    admission = json.loads(result.stdout)["admission"]
    assert not target.obj("get", "applications", "-A")["items"]
    target.run("create", "-f", "-", data=encode(admission))
    wait_ready(target)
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
    result = cli(*held, "--create-writer-uid", sa["metadata"]["uid"])
    assert result.returncode == 0, result.stderr
    transition = json.loads(result.stdout)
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
    not_granted = cli(*run, str(writer))
    assert not_granted.returncode == 1 and b"checkout guard" in not_granted.stderr, (
        not_granted.stderr
    )
    target.run(
        "replace", "-f", "-", data=encode(transition["replaceApplicationPolicy"])
    )
    wait_ready(target, 2)
    target.run("create", "-f", CHECKOUT_MANIFESTS / "root-create-grant.yaml")
    alternate = cli(*run, str(target.kubeconfig))
    assert alternate.returncode == 1
    check_controls(
        target, tmp_path, root, child, correct, writer, old_writer, controller
    )
    assert cli(*run, str(old_writer)).returncode == 1
    policy = tmp_path / "policy.dsse.json"
    current = policy.read_bytes()
    policy.write_bytes((tmp_path / "expired-policy.dsse.json").read_bytes())
    stale = cli(*run, str(writer))
    assert stale.returncode == 1 and b"freshness" in stale.stderr, stale.stderr
    policy.write_bytes(current)
    assert not target.obj("get", "applications", "-A")["items"]
    effect_uid, attempts = interrupted_create(target, tmp_path, env, run, writer, root)
    sync_denials = argo_controls(
        target, tools.argocd, tmp_path, root["metadata"]["name"]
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
    denied = target.run(
        "-n",
        "argocd",
        "patch",
        "app",
        root["metadata"]["name"],
        "--type=merge",
        "-p",
        '{"operation":{"sync":{}}}',
        check=False,
    )
    assert denied.returncode and b"Checkout hold" in denied.stderr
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
                "syncDenials": sync_denials,
                "operation": False,
            }
        )
    )


def check_controls(target, tmp, root, child, correct, writer, old_writer, controller):
    def submit(resource, config, *, dry=False):
        flags = ("--dry-run=server",) if dry else ()
        return target.run(
            "create",
            "-f",
            "-",
            *flags,
            config=config,
            check=False,
            data=encode(resource),
        )

    assert submit(root, old_writer, dry=True).returncode == 0
    assert submit(child, controller, dry=True).returncode == 0
    assert submit(correct, old_writer).returncode != 0
    assert b"Checkout hold" in submit(root, writer).stderr
    assert b"Checkout hold" in submit(child, writer).stderr
    assert submit(child, controller).returncode != 0
    assert submit(root, controller, dry=True).returncode != 0
    assert submit(child, old_writer, dry=True).returncode != 0
    bad_namespace = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": "checkout-fourth"},
    }
    assert b"Checkout hold" in submit(bad_namespace, controller, dry=True).stderr
    changes = [
        ("metadata", {"name": "renamed-child"}),
        (
            "spec",
            {
                "source": {
                    **child["spec"]["source"],
                    "targetRevision": "sha256:" + "0" * 64,
                }
            },
        ),
        ("spec", {"source": {**child["spec"]["source"], "path": "changed"}}),
        ("spec", {"project": "default"}),
        ("spec", {"syncPolicy": {"automated": {"enabled": True}}}),
        ("spec", {"syncPolicy": {"automated": {"prune": True}}}),
    ]
    for component, change in changes:
        altered = {**child, component: {**child[component], **change}}
        result = submit(altered, controller, dry=True)
        assert result.returncode and b"Checkout hold" in result.stderr, result.stderr
    for name in ("checkout-installer", "checkout-v1"):
        result = submit(root, target.actor_config(tmp, name, duration="30m"))
        assert result.returncode and b"Forbidden" in result.stderr, result.stderr
    print(
        "Seven graph mutations denied, both ordinary Kubernetes creates forbidden, both approved dry-runs accepted and child persistence denied"
    )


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


def interrupted_create(target, tmp, env, run, writer, root):
    dirs = [
        launch_bin(target, tmp, name, mode)
        for name, mode in [
            ("reply-loss", "lose"),
            ("competitor", "win"),
            ("fresh", "win"),
        ]
    ]
    clean = [tmp / f"cwd{i}" for i in range(3)]
    for d in clean:
        d.mkdir()

    def command(index):
        # Before launch, provision independent copies of all inputs outside the empty cwd.
        inputs = tmp / f"inputs-{index}"
        inputs.mkdir(mode=0o700)
        received = shutil.copytree(tmp / "received", inputs / "received")
        for name in (
            "enrollment.json",
            "policy.dsse.json",
            "trusted-root.json",
            "grant.json",
        ):
            shutil.copyfile(tmp / name, inputs / name)
        (inputs / "cosign-linux-amd64").symlink_to(
            (tmp / "cosign-linux-amd64").resolve()
        )
        observation = shutil.copyfile(target.kubeconfig, inputs / "observer.kubeconfig")
        observation.chmod(0o600)
        registered = json.loads((tmp / "registration.json").read_bytes())
        registration = site_file(
            inputs / "registration.json", {**registered, "kubeconfig": str(observation)}
        )
        credential = shutil.copyfile(writer, inputs / "writer.kubeconfig")
        credential.chmod(0o600)
        command = [
            run[0],
            received,
            run[2],
            "--registration",
            registration,
            "--checkout-enrollment",
            inputs,
            "--authorization",
            inputs / "grant.json",
            "--writer-kubeconfig",
            credential,
        ]
        return sp.Popen(
            [sys.executable, "-m", "handoff", *command],
            cwd=clean[index],
            env={**env, "PATH": str(dirs[index]) + os.pathsep + env["PATH"]},
            stdout=sp.PIPE,
            stderr=sp.PIPE,
        )

    before = create_counts(target)
    first, second = command(0), command(1)
    try:
        for path in dirs[:2]:
            for _ in range(300):
                if (path / "ready").exists():
                    break
                time.sleep(0.05)
            else:
                raise AssertionError(f"not ready {path}")
        (dirs[0] / "go").touch()
        lost_stdout, lost_stderr = first.communicate(timeout=20)
        assert first.returncode == -9 and not lost_stdout, lost_stderr
        committed = target.obj("get", "app", root["metadata"]["name"], "-n", "argocd")
        uid = committed["metadata"]["uid"]
        assert json.loads((dirs[0] / "result").read_text()) == {
            "status": 201,
            "uid": uid,
        }
        assert not list(clean[2].iterdir())
        recovery = command(2)
        recovered, error = recovery.communicate(timeout=30)
        assert recovery.returncode == 0, error
        assert (
            json.loads(recovered)["rootUid"],
            json.loads(recovered)["submission"],
        ) == (uid, "none")
        assert not (dirs[2] / "ready").exists()
        (dirs[1] / "go").touch()
        competed, error = second.communicate(timeout=20)
        assert second.returncode == 0, error
        assert json.loads(competed)["rootUid"] == uid
        assert json.loads((dirs[1] / "result").read_text()) == {
            "status": "AlreadyExists"
        }
        assert all(not list(p.iterdir()) for p in clean)
    finally:
        for proc in (first, second):
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
    after = create_counts(target)
    delta = {code: count - before.get(code, 0) for code, count in after.items()}
    assert {code: count for code, count in delta.items() if count} == {
        "201": 1,
        "409": 1,
    }
    return uid, {"apiRequests": 2, "freshRecovery": 0, "effects": 1}


def test_foreign_before_transition(tmp_path, monkeypatch, capsys, create_lab):
    from handoff.oci_release import verified_checkout

    _, target, tools = create_lab
    assert not target.obj("get", "applications", "-A")["items"]
    status, directory, descriptor = acquire_fixture_checkout(
        tmp_path, monkeypatch, cosign=tools.cosign
    )
    assert status == 0, capsys.readouterr().err
    capsys.readouterr()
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
    from handoff.cli import main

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
    assert main(preview) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["root"]["observation"] == "desired-fields-match"
    target.run("create", "-f", "-", data=encode(report["admission"]))
    wait_ready(target)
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
    assert main([*preview, "--create-writer-uid", creator]) == 1
    assert "root already exists under the hold" in capsys.readouterr().err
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
