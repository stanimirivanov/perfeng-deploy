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
    # Replay the original fixture signer and immutable package names under an isolated trust root.
    policies = tmp_path / "policies"
    policies.mkdir()
    original = resources.files
    for name in ("packages.json", "checkout-packages.json"):
        (policies / name).write_bytes((FIXTURE / "packages.json").read_bytes())
    monkeypatch.setattr(
        resources,
        "files",
        lambda module: policies if module == "handoff.registry" else original(module),
    )
    d, archive = graph(tmp_path, "forged" if case == "forged" else "real")
    (tmp_path / "cosign-linux-amd64").unlink()
    (tmp_path / "cosign-linux-amd64").symlink_to(Path(cosign).resolve())
    packages = json.loads((policies / "packages.json").read_bytes())
    objects = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar:
            h = member.name.split("/")[-1]
            data = tar.extractfile(member).read()
            for package in packages.values():
                for kind in ("manifests", "blobs"):
                    objects[f"https://ghcr.io/v2/{package}/{kind}/sha256:{h}"] = data

    return d, objects, packages


@pytest.mark.integration
@pytest.mark.parametrize("case", ["real", "forged", "expired-during-pull"])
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
        assert (
            "provenance verification failed" if case == "forged" else "freshness"
        ) in capsys.readouterr().err
        assert not output.exists()
