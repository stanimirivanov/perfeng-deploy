"""Anonymous acquisition through the installer, its package scopes and signed trust."""

from contextlib import contextmanager
from importlib import resources
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from acquisition_wire import certificate, fixture_transport, local_registry, bearer
from handoff.cli import main
from handoff.registry import Registry
from handoff.trust import resolve_approval
from test_acquisition import Response
from test_delivery import FIXTURE, graph


def test_public_token_exchange(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "ambient-canary")
    reviewed = json.loads(
        (
            Path(__file__).resolve().parents[1] / "qualification/checkout-packages.json"
        ).read_bytes()
    )
    calls = []

    @contextmanager
    def registry_get(url, headers):
        calls.append((url, headers.copy()))
        if len(calls) == 1:
            yield Response(
                401,
                headers=[
                    (
                        "WWW-Authenticate",
                        'Bearer realm="https://ghcr.io/token",service="ghcr.io"',
                    )
                ],
            )
        elif len(calls) == 2:
            yield Response(200, b'{"token":"anonymous"}')
        else:
            yield Response(200, b"public")

    reader = Registry.anonymous_checkout(registry_get)
    assert (reader.packages.releases, reader.packages.argo) == (
        reviewed["releases"],
        reviewed["argo"],
    )
    with reader.fetch(
        reviewed["releases"], "manifests", "sha256:" + "a" * 64
    ) as response:
        assert response.read(10) == b"public"
    assert "Authorization" not in calls[0][1]
    assert calls[1][1] == {}
    assert parse_qs(urlsplit(calls[1][0]).query)["scope"] == [
        "repository:" + reviewed["releases"] + ":pull"
    ]
    assert calls[2][1]["Authorization"] == "Bearer anonymous"


def fixture_checkout(tmp_path, monkeypatch, case):
    cosign = os.environ.get("PERFENG_TEST_COSIGN")
    if not cosign:
        pytest.skip("pinned Cosign required")
    original = resources.files
    # Rebuild the signed bytes using their historical package names.
    with monkeypatch.context() as build:
        build.setattr(
            resources,
            "files",
            lambda module: (
                FIXTURE if module == "handoff.registry" else original(module)
            ),
        )
        d, archive = graph(tmp_path, "forged" if case == "forged" else "real")
    (tmp_path / "cosign-linux-amd64").unlink()
    (tmp_path / "cosign-linux-amd64").symlink_to(Path(cosign).resolve())

    policies = tmp_path / "policies"
    policies.mkdir()
    public = (FIXTURE / "packages.json").read_bytes()
    private = original("handoff.registry").joinpath("packages.json").read_bytes()
    packages = json.loads(public)
    assert set(packages.values()).isdisjoint(json.loads(private).values())
    (policies / "checkout-packages.json").write_bytes(public)
    (policies / "packages.json").write_bytes(private)
    monkeypatch.setattr(
        resources,
        "files",
        lambda module: policies if module == "handoff.registry" else original(module),
    )

    objects = checkout_endpoints(tmp_path, d, archive, packages, case)
    return d, objects, packages


def checkout_endpoints(tmp_path, d, archive, packages, case):
    proof = resolve_approval(tmp_path, d).bundle.split("@")[1]
    index = json.loads((tmp_path / "layout/index.json").read_bytes())
    manifests = {entry["digest"]: packages["argo"] for entry in index["manifests"]}
    assert d in manifests
    manifests.update({d: packages["releases"], proof: packages["releases"]})
    objects = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:

        def content(digest):
            return tar.extractfile("blobs/sha256/" + digest[7:]).read()

        for digest, package in manifests.items():
            base = f"https://ghcr.io/v2/{package}"
            raw = content(digest)
            objects[f"{base}/manifests/{digest}"] = raw
            manifest = json.loads(raw)
            for blob in [manifest["config"], *manifest["layers"]]:
                objects[f"{base}/blobs/{blob['digest']}"] = content(blob["digest"])

    if case in {"wrong-package", "wrong-endpoint"}:
        child = next(
            digest for digest, pkg in manifests.items() if pkg == packages["argo"]
        )
        path = f"https://ghcr.io/v2/{packages['argo']}/manifests/{child}"
        misplaced = (
            path.replace(packages["argo"], packages["releases"])
            if case == "wrong-package"
            else path.replace("/manifests/", "/blobs/")
        )
        objects[misplaced] = objects.pop(path)
    return objects


def register_target(tmp_path, monkeypatch, on_read):
    registration = tmp_path / "registration.json"
    config = tmp_path / "kubeconfig"
    config.touch()
    registration.write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "kubeconfig": str(config),
                "context": "checkout",
                "kubeSystemUid": "registered",
            }
        )
    )
    calls = []
    resources = {}
    original = subprocess.run

    def observe(args, **kwargs):
        if args[0] != "kubectl":
            return original(args, **kwargs)
        assert args[1:7] == [
            "--kubeconfig",
            str(config),
            "--context",
            "checkout",
            "--request-timeout=8s",
            "get",
        ]
        name = args[8]
        calls.append(name)
        on_read()
        uid = (
            b'{"kind":"Namespace","metadata":{"name":"kube-system","uid":"registered"}}'
        )
        return subprocess.CompletedProcess(
            args, 0, stdout=uid if name == "kube-system" else resources.get(name, b"")
        )

    monkeypatch.setattr(subprocess, "run", observe)
    return registration, calls, resources


def check_checkout_hold(report, resources, command, capsys):
    project = report["root"]["desired"]["spec"]
    resources[project["project"]] = json.dumps(
        {
            "kind": "AppProject",
            "metadata": {
                "name": project["project"],
                "namespace": "argocd",
                "uid": "enrolled",
            },
            "spec": {
                "sourceRepos": [project["source"]["repoURL"]],
                "destinations": [project["destination"]],
                "clusterResourceWhitelist": [{"group": "", "kind": "Namespace"}],
                "namespaceResourceWhitelist": [
                    {"group": "argoproj.io", "kind": "Application"}
                ],
            },
        }
    ).encode()
    assert main(command + ["--hold-project-uid", "stale"]) == 1
    assert "project enrollment mismatch" in capsys.readouterr().err
    assert main(command + ["--hold-project-uid", "enrolled"]) == 0
    rules = json.loads(capsys.readouterr().out)["admission"]["items"]
    assert len(rules) == 4
    for policy, binding in zip(rules[::2], rules[1::2], strict=True):
        assert policy["spec"]["failurePolicy"] == "Fail"
        assert binding["spec"] == {
            "policyName": policy["metadata"]["name"],
            "validationActions": ["Deny"],
        }
        assert (
            "request.dryRun == true" in policy["spec"]["validations"][0]["expression"]
        )
    assert "checkout-writer" in rules[0]["spec"]["validations"][1]["expression"]
    assert (
        "argocd-application-controller"
        in rules[2]["spec"]["validations"][1]["expression"]
    )


def check_checkout_preview(tmp_path, output, digest, monkeypatch, capsys):
    policy = tmp_path / "policy.dsse.json"
    current = policy.read_bytes()
    expired = (tmp_path / "expired-policy.dsse.json").read_bytes()
    expire_on_read = False

    def on_read():
        if expire_on_read:
            policy.write_bytes(expired)

    registration, calls, resources = register_target(tmp_path, monkeypatch, on_read)
    command = [
        "preview-root",
        str(output),
        digest,
        "--registration",
        str(registration),
        "--checkout-enrollment",
        str(tmp_path),
    ]
    capsys.readouterr()
    assert main(command) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["root"]["observation"] == "absent"
    assert report["approval"]["policyVersion"] == 1
    assert calls[0] == calls[-1] == "kube-system"
    check_checkout_hold(report, resources, command, capsys)
    calls.clear()
    policy.write_bytes(expired)
    assert main(command) == 1
    assert "freshness" in capsys.readouterr().err and not calls
    policy.write_bytes(current)
    expire_on_read = True
    assert main(command) == 1 and calls
    result = capsys.readouterr()
    assert "freshness" in result.err and not result.out
    policy.write_bytes(current)
    calls.clear()
    check_tampered_output(command, output, calls, capsys)


def check_tampered_output(command, output, calls, capsys):
    receipt = output / "receipt.json"
    original_receipt = receipt.read_bytes()
    receipt.write_bytes(b"{}")
    assert main(command) == 1
    assert "installer receipt mismatch" in capsys.readouterr().err and not calls
    receipt.write_bytes(original_receipt)
    proof = json.loads(original_receipt)["bundle"].split("@sha256:")[1]
    (output / "layout/blobs/sha256" / proof).write_bytes(b"{}")
    assert main(command) == 1
    assert "digest mismatch" in capsys.readouterr().err and not calls


def acquire_fixture_checkout(tmp_path, monkeypatch, case="real"):
    d, objects, packages = fixture_checkout(tmp_path, monkeypatch, case)

    def anonymous(request, reply):
        if request.target.startswith("/token?"):
            assert request.auth is None
            scope = parse_qs(urlsplit(request.target).query)["scope"][0]
            package = scope.split(":")[1]
            assert (
                scope == f"repository:{package}:pull" and package in packages.values()
            )
            reply.status = 200
            reply.data = json.dumps({"token": bearer(package)[7:]}).encode()
            if case == "expired-during-pull":
                (tmp_path / "policy.dsse.json").write_bytes(
                    (tmp_path / "expired-policy.dsse.json").read_bytes()
                )

    output = tmp_path / "received"
    with (
        local_registry(
            SimpleNamespace(objects=objects), certificate(tmp_path), change=anonymous
        ) as (port, pem, _),
        fixture_transport(port, pem),
    ):
        status = main(
            ["acquire-approved", str(tmp_path), d, str(output), "--anonymous"]
        )
    return status, output, d


@pytest.mark.integration
@pytest.mark.parametrize(
    "case", ["real", "forged", "expired-during-pull", "wrong-package", "wrong-endpoint"]
)
def test_anonymous_installer_verifies_before_delivery(
    tmp_path, monkeypatch, capsys, case
):
    status, output, d = acquire_fixture_checkout(tmp_path, monkeypatch, case)
    if case == "real":
        assert status == 0, capsys.readouterr().err
        assert json.loads((output / "receipt.json").read_bytes())[
            "descriptor"
        ].endswith("@" + d)
        assert (output / "layout/descriptor.json").read_bytes() == (
            tmp_path / "layout/descriptor.json"
        ).read_bytes()
        assert (output / "approval-membership.json").is_file()
        check_checkout_preview(tmp_path, output, d, monkeypatch, capsys)
    else:
        assert status == 1
        reason = {
            "forged": "provenance verification failed",
            "expired-during-pull": "freshness",
            "wrong-package": "registry read refused",
            "wrong-endpoint": "registry read refused",
        }[case]
        assert reason in capsys.readouterr().err
        assert not output.exists()
