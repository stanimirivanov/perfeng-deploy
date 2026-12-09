"""Anonymous acquisition through the installer, its package scopes and signed trust."""

from contextlib import contextmanager
from importlib import resources
import io
import json
import os
from pathlib import Path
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


@pytest.mark.integration
@pytest.mark.parametrize(
    "case", ["real", "forged", "expired-during-pull", "wrong-package", "wrong-endpoint"]
)
def test_anonymous_installer_verifies_before_delivery(
    tmp_path, monkeypatch, capsys, case
):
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
    if case == "real":
        assert status == 0, capsys.readouterr().err
        assert json.loads((output / "receipt.json").read_bytes())[
            "descriptor"
        ].endswith("@" + d)
        assert (output / "layout/descriptor.json").read_bytes() == (
            tmp_path / "layout/descriptor.json"
        ).read_bytes()
        assert (output / "approval-membership.json").is_file()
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
