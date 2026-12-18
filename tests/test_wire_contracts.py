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
from acquisition_wire import Response, sha
from acquisition_graph import Exchange, Graph


@pytest.fixture
def retained(tmp_path, runtime_selection, runtime_records):
    inputs = ReleaseInputs(
        {}, runtime_selection, {"inputs": []}, "a" * 40, runtime_records, [], []
    )
    return tmp_path, retain(tmp_path, inputs)


def test_current_rollback_candidate_reproduces_offline(retained):
    path, digest = retained
    assert verify(path, digest)["requirements"] == []
    assert (path / "descriptor.json").read_bytes() == encode(
        json.loads((path / "descriptor.json").read_bytes())
    )


def test_legacy_payload_without_explicit_policy_is_unsupported(retained):
    path, _ = retained
    descriptor_file = path / "descriptor.json"
    payload_file = path / "payload.json"
    index = json.loads(payload_file.read_bytes())
    del index["runtimeTemplates"]
    payload_file.write_bytes(encode(index))
    descriptor = json.loads(descriptor_file.read_bytes())
    descriptor["payload"] = sha(payload_file.read_bytes())
    descriptor_file.write_bytes(encode(descriptor))
    with pytest.raises(
        Refused, match="unsupported release format.*runtimeTemplates"
    ) as refusal:
        verify(path, sha(descriptor_file.read_bytes()))
    assert refusal.value.code == Code.BUNDLE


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
def test_bundle_member_integrity(tmp_path, change, runtime_selection, runtime_records):
    obj = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "secret"}}
    inputs = ReleaseInputs(
        {},
        runtime_selection,
        {"inputs": []},
        "a" * 40,
        [Record("app", "a" * 40, "root", "ns", obj), *runtime_records],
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
        ["acquire-stream", "--help", "--descriptor", "canary"],
        ["unknown", "canary"],
    ):
        assert main(args) == 1
        printed = capsys.readouterr()
        assert not printed.out
        assert "canary" not in printed.err


@pytest.mark.parametrize(
    "policy",
    [
        {
            "deployment": "typo",
            "namespaceEnv": "N",
            "volume": "v",
            "pathPrefix": "jobs/",
        },
        {
            "deployment": "app",
            "namespaceEnv": "N",
            "volume": "v",
            "pathPrefix": "typo/",
        },
    ],
)
def test_explicit_runtime_policy_must_expand_jobs(tmp_path, policy):
    cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "r"}}
    deploy = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "app"},
        "spec": {
            "template": {
                "spec": {
                    "containers": [{"env": [{"name": "N", "value": "ns"}]}],
                    "volumes": [
                        {
                            "name": "v",
                            "configMap": {
                                "name": "r",
                                "items": [{"key": "j", "path": "jobs/j"}],
                            },
                        }
                    ],
                }
            }
        },
    }
    records = [Record("app", "rev", "root", "ns", doc) for doc in (cm, deploy)]
    inputs = ReleaseInputs(
        {},
        {"stages": ["root"], "target": {}, "runtimeTemplates": policy},
        {"inputs": []},
        "a" * 40,
        records,
        [],
        [],
    )
    with pytest.raises(Refused) as refused:
        retain(tmp_path, inputs)
    assert refused.value.code is Code.BUNDLE


def test_missing_contract_keys_identifies_consumer():
    record = Record(
        "app",
        "rev",
        "root",
        "ns",
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "fixture"},
            "spec": {"containers": [], "imagePullSecrets": [{"name": "access"}]},
        },
    )
    contract = {
        "application": "app",
        "revision": "rev",
        "namespace": "ns",
        "kind": "Secret",
        "name": "access",
    }
    with pytest.raises(Refused) as refused:
        build_inventory(
            {}, [record], stages=["root"], classifications=[], contracts=[contract]
        )
    assert refused.value.code is Code.INVENTORY
    assert refused.value.location == "app@rev Pod/fixture"


@pytest.mark.parametrize(
    "now,expired", [(299.999, False), (300.0, True), (301.0, True)]
)
def test_deadline_boundary_includes_the_last_instant(now, expired):
    graph = Graph()
    current = 0.0
    client = Registry("actor", "token", graph.get, clock=lambda: current)
    current = now
    if expired:
        with pytest.raises(Refused) as refused:
            client.deadline.remaining()
        assert refused.value.code is Code.DEADLINE
        assert str(refused.value) == "acquisition deadline exceeded"
    else:
        assert client.deadline.remaining() == pytest.approx(300.0 - now)


@pytest.mark.parametrize(
    "annotation",
    [
        {"argocd.argoproj.io/hook": "PreSync"},
        {"argocd.argoproj.io/sync-wave": "late"},
        {"argocd.argoproj.io/sync-wave": []},
    ],
)
def test_unordered_resources_require_review(annotation):
    record = Record(
        "app",
        "rev",
        "root",
        "ns",
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"annotations": annotation, "name": "fixture"},
        },
    )
    with pytest.raises(Refused) as refused:
        build_inventory({}, [record], stages=["root"], classifications=[])
    assert refused.value.location == "app@rev Secret/fixture"


@pytest.mark.parametrize(
    "stages,rows",
    [
        ([], []),
        (["root", "root"], []),
        (["root"], [{}]),
        (["root"], [{"namespace": "ns", "kind": "Secret", "name": "s"}] * 2),
    ],
)
def test_incomplete_or_duplicate_inventory_identity_is_refused(stages, rows):
    with pytest.raises(Refused):
        build_inventory({}, [], stages=stages, classifications=rows)


@pytest.mark.parametrize("stages,names", [(["late"], ["x"]), (["root"], ["x", "x"])])
def test_ambiguous_producer_stage_is_refused(stages, names):
    records = [
        Record(
            "app",
            "rev",
            "root",
            "ns",
            {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name}},
        )
        for name in names
    ]
    with pytest.raises(Refused):
        build_inventory({}, records, stages=stages, classifications=[])


@pytest.mark.parametrize("damage", ["unexpected-file", "format", "path", "derived"])
def test_digest_rebinding_does_not_change_bundle_rules(retained, damage):
    directory, digest = retained
    if damage == "unexpected-file":
        (directory / "extra").touch()
    else:
        descriptor = json.loads((directory / "descriptor.json").read_bytes())
        if damage == "format":
            descriptor["format"] = "unknown"
        elif damage == "path":
            payload = json.loads((directory / "payload.json").read_bytes())
            payload["members"] = [{"path": "other"}]
            data = encode(payload)
            (directory / "payload.json").write_bytes(data)
            descriptor["payload"] = sha(data)
        else:
            data = encode({"requirements": ["unapproved"]})
            (directory / "handoff.json").write_bytes(data)
            descriptor["handoff"] = sha(data)
        encoded = encode(descriptor)
        (directory / "descriptor.json").write_bytes(encoded)
        digest = sha(encoded)
    with pytest.raises(Refused) as refused:
        verify(directory, digest)
    assert refused.value.code is Code.BUNDLE


def test_controller_binding_refuses_fields_outside_approved_identity():
    consumer = Record(
        "app",
        "rev",
        "work",
        "ns",
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "run"},
            "spec": {"containers": [], "imagePullSecrets": [{"name": "pull"}]},
        },
    )
    producer = Record(
        "app",
        "rev",
        "foundation",
        "ns",
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "controller"}},
    )
    binding = {
        "application": "app",
        "revision": "rev",
        "namespace": "ns",
        "kind": "Service",
        "name": "controller",
        "extra": "unreviewed",
    }
    decision = {
        "namespace": "ns",
        "kind": "Secret",
        "name": "pull",
        "role": "ops",
        "procedure": "supply",
        "producer": binding,
        "readiness": "Ready",
    }
    with pytest.raises(Refused) as refused:
        build_inventory(
            {},
            [producer, consumer],
            stages=["foundation", "work"],
            classifications=[decision],
        )
    assert refused.value.code is Code.INVENTORY
