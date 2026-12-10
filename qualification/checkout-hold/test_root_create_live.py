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
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from handoff.canonical_json import encode
from test_public_installer import acquire_fixture_checkout
from test_root_create import FIXTURES, native_owner, project_for

REPO = FIXTURES.parents[1]
CTX = "kind-perfeng-82-disposable"
LAB = os.environ.get("PERFENG_ROOT_CREATE_LAB")
if not LAB:
    pytest.skip(
        "set PERFENG_ROOT_CREATE_LAB to the disposable kubeconfig directory",
        allow_module_level=True,
    )
Q = Path(LAB).resolve()
ADMIN = Q / "admin.kubeconfig"
K = shutil.which("kubectl")
ARGO = shutil.which("argocd")


def k(*args, config=ADMIN, data=None, check=True):
    context = "kind-perfeng-82-foreign" if config == Q / "foreign.kubeconfig" else CTX
    p = sp.run(
        [K, "--kubeconfig", config, "--context", context, *args],
        input=data,
        capture_output=True,
        timeout=30,
    )
    if check and p.returncode:
        raise AssertionError(p.stderr.decode())
    return p


def obj(*args, config=ADMIN):
    return json.loads(k(*args, "-o", "json", config=config).stdout)


def site_file(path, config):
    path.write_bytes(encode(config))
    path.chmod(0o600)
    return path


def kubeconfig(tmp, actor):
    token = (
        k("-n", "argocd", "create", "token", actor, "--duration=30m")
        .stdout.decode()
        .strip()
    )
    cfg = obj("config", "view", "--raw", "--minify")
    cfg["users"][0]["user"] = {"token": token}
    return site_file(tmp / (actor + ".kubeconfig"), cfg)


def wait_ready(gen=1, config=ADMIN):
    for _ in range(50):
        policy = obj(
            "get",
            "validatingadmissionpolicy",
            "perfeng-checkout-hold-applications",
            config=config,
        )
        if policy.get("status", {}).get("observedGeneration") == gen:
            assert not policy["status"]["typeChecking"].get("expressionWarnings"), (
                policy["status"]
            )
            return
        time.sleep(0.2)
    raise AssertionError(policy)


def launch_bin(tmp, name, mode):
    control = tmp / name
    control.mkdir()
    shim = control / "kubectl"
    shim.write_text(f"""#!{sys.executable}
import json, os, signal, subprocess, sys, time
from pathlib import Path
from urllib.parse import urlsplit
control = Path({str(control)!r})
args = sys.argv[1:]
real = {str(K)!r}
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


def argo_controls(tmp, root):
    # Account tokens and configuration stay in the disposable test directory.
    for filename, cm in [
        ("argocd-accounts.json", "argocd-cm"),
        ("argocd-rbac.json", "argocd-rbac-cm"),
    ]:
        k(
            "-n",
            "argocd",
            "patch",
            "cm",
            cm,
            "--type=merge",
            "--patch-file",
            FIXTURES / filename,
        )
    with sp.Popen(
        [
            K,
            "--kubeconfig",
            ADMIN,
            "--context",
            CTX,
            "-n",
            "argocd",
            "port-forward",
            "svc/argocd-server",
            ":443",
            "--address",
            "127.0.0.1",
        ],
        stdout=sp.PIPE,
        stderr=sp.PIPE,
    ) as forward:
        try:
            line = forward.stdout.readline().decode().strip()
            assert line.startswith("Forwarding from 127.0.0.1:")
            port = line.split()[2].rsplit(":", 1)[1]
            config = tmp / "argocd-config"

            cert = k(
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
                        ARGO,
                        "--config",
                        config,
                        "--server",
                        "localhost:" + port,
                        "--server-crt",
                        public_cert,
                        "--grpc-web",
                        *args,
                    ],
                    env={**os.environ, "ARGOCD_AUTH_TOKEN": token},
                    capture_output=True,
                    timeout=20,
                )

            with closing(
                http.client.HTTPSConnection(
                    "localhost", int(port), context=tls, timeout=12
                )
            ) as api:
                password = k(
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


def test_disposable(tmp_path, monkeypatch, capsys):
    check_disposable_config(ADMIN, CTX)
    assert not obj("get", "applications", "-A")["items"]
    namespaces_before = {
        n["metadata"]["name"] for n in obj("get", "namespaces")["items"]
    }
    tmp_path.chmod(0o700)
    status, directory, descriptor = acquire_fixture_checkout(tmp_path, monkeypatch)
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
    project = json.loads(
        k("create", "-f", "-", "-o", "json", data=encode(project_for(root))).stdout
    )
    uid = project["metadata"]["uid"]
    target_uid = obj("get", "ns", "kube-system")["metadata"]["uid"]
    reg = site_file(
        tmp_path / "registration.json",
        {
            "schemaVersion": 1,
            "kubeconfig": str(ADMIN),
            "context": CTX,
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
    assert not obj("get", "applications", "-A")["items"]
    k("create", "-f", "-", data=encode(admission))
    wait_ready()
    k("apply", "-f", FIXTURES / "access.yaml", "-f", FIXTURES / "root-creator.yaml")
    sa = obj("-n", "argocd", "get", "sa", "checkout-root-creator")
    result = cli(*held, "--create-writer-uid", sa["metadata"]["uid"])
    assert result.returncode == 0, result.stderr
    transition = json.loads(result.stdout)
    assert not obj("get", "applications", "-A")["items"]
    grant = site_file(tmp_path / "grant.json", transition["replaceApplicationPolicy"])
    correct = copy.deepcopy(root)
    correct["metadata"]["ownerReferences"] = [native_owner(sa["metadata"]["uid"])]
    writer = kubeconfig(tmp_path, "checkout-root-creator")
    old_writer = kubeconfig(tmp_path, "checkout-writer")
    controller = kubeconfig(tmp_path, "argocd-application-controller")
    run = ["create-root", *args, "--authorization", str(grant), "--writer-kubeconfig"]
    not_granted = cli(*run, str(writer))
    assert not_granted.returncode == 1 and b"checkout guard" in not_granted.stderr, (
        not_granted.stderr
    )
    k("replace", "-f", "-", data=encode(transition["replaceApplicationPolicy"]))
    wait_ready(2)
    k("create", "-f", FIXTURES / "root-create-grant.yaml")
    alternate = cli(*run, str(ADMIN))
    assert alternate.returncode == 1
    check_controls(tmp_path, root, child, correct, writer, old_writer, controller)
    assert cli(*run, str(old_writer)).returncode == 1
    policy = tmp_path / "policy.dsse.json"
    current = policy.read_bytes()
    policy.write_bytes((tmp_path / "expired-policy.dsse.json").read_bytes())
    stale = cli(*run, str(writer))
    assert stale.returncode == 1 and b"freshness" in stale.stderr, stale.stderr
    policy.write_bytes(current)
    assert not obj("get", "applications", "-A")["items"]
    effect_uid, attempts = interrupted_create(tmp_path, env, run, writer, root)
    sync_denials = argo_controls(tmp_path, root["metadata"]["name"])
    final = obj("get", "applications", "-A")["items"]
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
        n["metadata"]["name"] for n in obj("get", "namespaces")["items"]
    } == namespaces_before
    denied = k(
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


def check_controls(tmp, root, child, correct, writer, old_writer, controller):
    def submit(resource, config, *, dry=False):
        flags = ("--dry-run=server",) if dry else ()
        return k(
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
        result = submit(root, kubeconfig(tmp, name))
        assert result.returncode and b"Forbidden" in result.stderr, result.stderr
    print(
        "Seven graph mutations denied, both ordinary Kubernetes creates forbidden, both approved dry-runs accepted and child persistence denied"
    )


def create_counts():
    counts = {}
    for metric in k("get", "--raw", "/metrics").stdout.decode().splitlines():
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


def interrupted_create(tmp, env, run, writer, root):
    dirs = [
        launch_bin(tmp, name, mode)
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
        observation = shutil.copyfile(ADMIN, inputs / "observer.kubeconfig")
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
            env={**env, "PATH": str(dirs[index]) + ":" + env["PATH"]},
            stdout=sp.PIPE,
            stderr=sp.PIPE,
        )

    before = create_counts()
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
        committed = obj("get", "app", root["metadata"]["name"], "-n", "argocd")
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
    after = create_counts()
    delta = {code: count - before.get(code, 0) for code, count in after.items()}
    assert {code: count for code, count in delta.items() if count} == {
        "201": 1,
        "409": 1,
    }
    return uid, {"apiRequests": 2, "freshRecovery": 0, "effects": 1}


def check_disposable_config(config, context):
    recorded = obj("config", "view", "--minify", config=config)
    assert recorded["current-context"] == context
    assert (
        urlsplit(recorded["clusters"][0]["cluster"]["server"]).hostname == "127.0.0.1"
    )


def test_foreign_before_transition(tmp_path, monkeypatch, capsys):
    from handoff.oci_release import verified_checkout

    config = Q / "foreign.kubeconfig"
    context = "kind-perfeng-82-foreign"
    check_disposable_config(config, context)
    assert not obj("get", "applications", "-A", config=config)["items"]
    status, directory, descriptor = acquire_fixture_checkout(tmp_path, monkeypatch)
    assert status == 0, capsys.readouterr().err
    capsys.readouterr()
    receipt = json.loads((directory / "receipt.json").read_bytes())
    graph, _ = verified_checkout(
        directory / "layout", receipt["descriptor"], receipt["bundle"]
    )
    project = json.loads(
        k(
            "create",
            "-f",
            "-",
            "-o",
            "json",
            config=config,
            data=encode(project_for(graph.root)),
        ).stdout
    )
    foreign = json.loads(
        k(
            "create", "-f", "-", "-o", "json", config=config, data=encode(graph.root)
        ).stdout
    )
    assert foreign["spec"] == graph.root["spec"]
    registration = site_file(
        tmp_path / "registration.json",
        {
            "schemaVersion": 1,
            "kubeconfig": str(config),
            "context": context,
            "kubeSystemUid": obj("get", "namespace", "kube-system", config=config)[
                "metadata"
            ]["uid"],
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
    k("create", "-f", "-", data=encode(report["admission"]), config=config)
    wait_ready(config=config)
    k("apply", "-f", FIXTURES / "root-creator.yaml", config=config)
    creator = obj("get", "sa", "checkout-root-creator", "-n", "argocd", config=config)[
        "metadata"
    ]["uid"]
    assert main([*preview, "--create-writer-uid", creator]) == 1
    assert "root already exists under the hold" in capsys.readouterr().err
    (final,) = obj("get", "applications", "-A", config=config)["items"]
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
