"""Release compatibility, manifest refusal and transport clock contracts."""

import io
import json
from datetime import UTC, datetime
import pytest
from handoff import Refused
from handoff.models import Record, ReleaseInputs
from handoff.release import retain, verify
from handoff.canonical_json import encode
from handoff.inventory import build_inventory
from handoff.registry import Registry
from handoff.errors import Code
from handoff.cli import main
from test_acquisition import Exchange, Response, sha, Graph


@pytest.fixture
def retained(tmp_path):
    inputs = ReleaseInputs(
        {}, {"stages": ["root"], "target": {}}, {"inputs": []}, "a" * 40, [], [], []
    )
    return tmp_path, retain(tmp_path, inputs)


def test_v1_bundle_without_runtime_policy_reproduces(retained):
    path, digest = retained
    assert verify(path, digest)["requirements"] == []
    assert (path / "descriptor.json").read_bytes() == encode(
        json.loads((path / "descriptor.json").read_bytes())
    )


@pytest.mark.parametrize(
    "member",
    ["descriptor.json", "payload.json", "delivery.json", "root.json", "handoff.json"],
)
def test_digest_match_does_not_authorize_ambiguous_json(retained, member):
    path, digest = retained
    data = b'{"a":1,"a":2}'
    new_digest = sha(data)
    descriptor_file = path / "descriptor.json"
    if member != "descriptor.json":
        field = {
            "payload.json": "payload",
            "root.json": "enrollment",
            "handoff.json": "handoff",
            "delivery.json": "classification",
        }[member]
        descriptor = json.loads(descriptor_file.read_bytes())
        descriptor[field] = new_digest
        descriptor_file.write_bytes(encode(descriptor))
        digest = sha(descriptor_file.read_bytes())
    else:
        digest = new_digest
    (path / member).write_bytes(data)
    with pytest.raises(Refused) as refused:
        verify(path, digest)
    assert refused.value.code == Code.JSON_DUPLICATE


@pytest.mark.parametrize(
    "change", ["symlink", "extra", "missing", "digest", "private", "snapshot"]
)
def test_bundle_member_integrity(tmp_path, change):
    obj = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "secret"}}
    inputs = ReleaseInputs(
        {},
        {"stages": ["root"], "target": {}},
        {"inputs": []},
        "a" * 40,
        [Record("app", "a" * 40, "root", "ns", obj)],
        [],
        [],
    )
    if change == "private":
        obj["data"] = {"key": "canary"}
    if change == "snapshot":
        obj["metadata"]["annotations"] = {
            "kubectl.kubernetes.io/last-applied-configuration": "canary"
        }
    if change in {"private", "snapshot"}:
        with pytest.raises(Refused):
            retain(tmp_path, inputs)
        return
    digest = retain(tmp_path, inputs)
    member = tmp_path / "manifests/0000.json"
    if change == "symlink":
        member.unlink()
        member.symlink_to(tmp_path / "root.json")
    elif change == "extra":
        (tmp_path / "manifests/extra.json").touch()
    elif change == "missing":
        member.unlink()
    else:
        member.write_bytes(b"{}")
    with pytest.raises(Refused):
        verify(tmp_path, digest)


@pytest.mark.parametrize(
    "kind,api,spec",
    [
        ("Ingress", "networking.k8s.io/v1", {"defaultBackend": {"resource": {}}}),
        ("Ingress", "networking.k8s.io/v1", {"tls": [{"secretName": "s"}]}),
        ("Gateway", "gateway.networking.k8s.io/v1", {"tls": {}}),
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            {"listeners": [{"tls": {"unknown": True}}]},
        ),
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            {"listeners": [{"tls": {"certificateRefs": [{"kind": "Other"}]}}]},
        ),
        (
            "HTTPRoute",
            "gateway.networking.k8s.io/v1",
            {"rules": [{"filters": ["unknown"]}]},
        ),
        (
            "HTTPRoute",
            "gateway.networking.k8s.io/v1",
            {"rules": [{"backendRefs": [{"kind": "Other"}]}]},
        ),
        (
            "BackendTLSPolicy",
            "gateway.networking.k8s.io/v1",
            {"validation": {}, "options": {}},
        ),
        ("CiliumNetworkPolicy", "cilium.io/v2", {"ingress": [{"terminatingTLS": {}}]}),
        ("Unknown", "v1", {}),
        ("Pod", "v1", {"containers": "invalid"}),
        (
            "Pod",
            "v1",
            {
                "containers": [],
                "volumes": [{"name": "v", "secret": {"items": "invalid"}}],
            },
        ),
        ("Pod", "v1", {"containers": [], "imagePullSecrets": [{"name": "INVALID"}]}),
    ],
)
def test_incomplete_or_unclassified_manifest_reports_location(kind, api, spec):
    record = Record(
        "app",
        "rev",
        "stage",
        "ns",
        {
            "apiVersion": api,
            "kind": kind,
            "metadata": {"name": "fixture"},
            "spec": spec,
        },
    )
    with pytest.raises(Refused) as refused:
        build_inventory({}, [record], stages=["stage"], classifications=[])
    assert refused.value.code is Code.INVENTORY


@pytest.mark.parametrize("issued_at", ["2000-01-01T00:00:00Z", "invalid", None])
def test_token_age_uses_the_issuer_clock(issued_at):
    fixture = Exchange()
    fixture.client = Registry(
        "actor",
        "fixture",
        fixture.get,
        clock=lambda: 1.0,
        wall_clock=lambda: datetime(2001, 1, 1, tzinfo=UTC),
    )
    fixture.build = lambda url, headers: (
        Response(200, json.dumps({"token": "fixture", "issued_at": issued_at}).encode())
        if "/token?" in url
        else fixture.pull(url, headers)
    )
    with pytest.raises(Refused):
        fixture.fetch()
    assert len(fixture.calls) == 2


def test_acquisition_uses_one_elapsed_time_budget():
    graph = Graph()
    from handoff.acquire import acquire

    ticks = iter([0.0, 0.0, 301.0])
    registry = Registry("actor", "token", graph.get, clock=lambda: next(ticks))
    output = io.BytesIO()
    with pytest.raises(Refused) as refused:
        acquire(registry, output, *graph.roots)
    assert refused.value.code is Code.DEADLINE
    assert not output.getvalue()


def test_cli_argument_refusals_do_not_echo_values(capsys):
    for args in (
        [
            "acquire-stream",
            "--descriptor",
            "canary",
            "--descriptor",
            "canary",
            "--bundle",
            "canary",
        ],
        ["acquire-stream", "--unknown", "canary"],
        ["unknown", "canary"],
    ):
        assert main(args) == 1
        assert "canary" not in capsys.readouterr().err
