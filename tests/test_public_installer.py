"""Anonymous acquisition through the installer, its package scopes and signed trust."""

from contextlib import contextmanager
from importlib import resources
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from acquisition_wire import DELIVERY, Response, bearer, fixture_transport, signed
from checkout_fixtures import (
    acquire_fixture_checkout,
    checkout_registry,
    digest,
    register_target,
)
from checkout_rehearsals.sync_inputs import disposable_approval
from handoff.cli import main
from handoff.registry import Registry


def test_reviewed_checkout_package_allowlist_matches_installed_roles():
    root = Path(__file__).resolve().parents[1]
    reviewed = (root / "qualification/checkout-packages.json").read_bytes()
    installed = resources.files("handoff.registry").joinpath("checkout-packages.json")
    assert installed.read_bytes() == reviewed
    roles = json.loads(reviewed)
    assert roles == {
        "releases": "stanimirivanov/perfeng-deploy/releases",
        "argo": "stanimirivanov/perfeng-deploy/argo",
    }
    packages = Registry.anonymous_checkout().packages
    assert (packages.releases, packages.argo) == (roles["releases"], roles["argo"])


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


@pytest.mark.integration
@pytest.mark.parametrize(
    "case",
    [
        "real",
        "forged",
        "expired-during-pull",
        "wrong-package",
        "wrong-endpoint",
        "wrong-signer",
        "wrong-issuer",
        "wrong-trusted-root",
    ],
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
            "wrong-signer": "wrong builder or release materials",
            "wrong-issuer": "offline provenance verification failed",
            "wrong-trusted-root": "trusted root mismatch",
        }[case]
        assert reason in capsys.readouterr().err
        assert not output.exists()


@pytest.mark.integration
@pytest.mark.parametrize(
    "substitution", [None, "approval.dsse.json", "approval-membership.json"]
)
def test_disposable_sync_preview_uses_lab_evidence(
    tmp_path, monkeypatch, capsys, substitution
):
    status, original, _ = acquire_fixture_checkout(tmp_path, monkeypatch)
    assert status == 0, capsys.readouterr().err
    capsys.readouterr()
    original_files = {
        path.relative_to(original): path.read_bytes()
        for path in original.rglob("*")
        if path.is_file()
    }
    receipt = json.loads(original_files[Path("receipt.json")])
    scratch = tmp_path / "disposable"
    scratch.mkdir(mode=0o700)
    for name, value in {
        "PERFENG_ROOT_SYNC_DESCRIPTOR": receipt["descriptor"],
        "PERFENG_ROOT_SYNC_BUNDLE": receipt["bundle"],
        "GIT_DIR": str(tmp_path / "unrelated-git-directory"),
    }.items():
        monkeypatch.setenv(name, value)
    received, enrollment, d, _, _ = disposable_approval(
        scratch,
        original,
        tmp_path / "trusted-root.json",
        (tmp_path / "cosign-linux-amd64").resolve(),
    )
    for path, raw in original_files.items():
        assert (original / path).read_bytes() == raw
        if path.name in (
            "policy.dsse.json",
            "approval.dsse.json",
            "approval-membership.json",
        ):
            assert (received / path).read_bytes() != raw
        else:
            assert (received / path).read_bytes() == raw
    lab_policy = (enrollment / "policy.dsse.json").read_bytes()
    assert (received / "policy.dsse.json").read_bytes() == lab_policy
    assert not (tmp_path / "unrelated-git-directory").exists()
    registration, calls, _ = register_target(scratch, monkeypatch, lambda: None)
    command = [
        "preview-root",
        str(received),
        d,
        "--registration",
        str(registration),
        "--checkout-enrollment",
        str(enrollment),
    ]
    if substitution:
        (received / substitution).write_bytes(original_files[Path(substitution)])
        assert main(command) == 1
        result = capsys.readouterr()
        assert "invalid approval membership proof" in result.err
        assert not result.out and not calls
        return
    assert main(command) == 0, capsys.readouterr().err
    approval = json.loads(capsys.readouterr().out)["approval"]
    assert approval["bundle"] == receipt["bundle"]
    assert approval["policyDigest"] == digest(lab_policy)
    assert calls[0] == calls[-1] == "kube-system"


@pytest.mark.integration
@pytest.mark.parametrize("fault", ["short", "altered", "second-hop", "none"])
def test_anonymous_delivery_isolated_and_atomic(tmp_path, monkeypatch, capsys, fault):
    monkeypatch.setenv("GH_TOKEN", "ambient-job-canary")
    monkeypatch.setenv("GITHUB_ACTOR", "ambient-actor")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:9")
    requests = []

    def observe(request, reply):
        requests.append(request)
        if request.host != DELIVERY:
            return
        if fault == "short":
            reply.data = reply.data[:-1]
        elif fault == "altered":
            reply.data = reply.data[:-1] + bytes([reply.data[-1] ^ 1])
        elif fault == "second-hop":
            reply.status = 307
            reply.headers = [("Location", f"https://{DELIVERY}/second")]

    output = tmp_path / "received"
    with (
        checkout_registry(tmp_path, monkeypatch, change=observe) as (d, port, cert),
        fixture_transport(port, cert),
    ):
        before = set(tmp_path.iterdir())
        status = main(
            ["acquire-approved", str(tmp_path), d, str(output), "--anonymous"]
        )
    result = capsys.readouterr()
    assert "ambient-job-canary" not in result.out + result.err
    assert "Canary" not in result.out + result.err
    check_delivery_requests(requests)
    if fault == "none":
        assert status == 0 and (output / "receipt.json").is_file()
    else:
        assert status == 1 and not result.out
        assert not output.exists() and set(tmp_path.iterdir()) == before


def check_delivery_requests(requests):
    delivered = [r for r in requests if r.host == DELIVERY]
    assert delivered and all(r.auth is None for r in delivered)
    assert not any(r.cookie for r in requests)
    for r in requests:
        if r.auth:
            assert r.target.startswith("/v2/")
            assert r.auth == bearer(r.target[4:].rsplit("/", 2)[0])
    assert [r.target for r in delivered] == [
        signed(r.target)
        for r in requests
        if r.host != DELIVERY and "/blobs/" in r.target and r.auth
    ]
