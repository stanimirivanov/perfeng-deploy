"""Verify retained V1 schema and member binding without rendering a release."""

import json
import pytest
from handoff import Refused
from handoff.canonical_json import encode
from handoff.errors import Code
from handoff.models import Record, ReleaseInputs
from handoff.release import retain, verify
from test_acquisition import sha


@pytest.fixture
def retained_workload(tmp_path, runtime_selection, runtime_records):
    record = Record(
        "control",
        "a" * 40,
        "root",
        "work",
        {"kind": "ConfigMap", "apiVersion": "v1", "metadata": {"name": "settings"}},
    )
    inputs = ReleaseInputs(
        {"kind": "Application"},
        {**runtime_selection, "target": {"kubeVersion": "1.35.0"}},
        {"inputs": []},
        "b" * 40,
        [record, *runtime_records],
        [],
        [{"name": "control"}],
    )
    retain(tmp_path, inputs)
    return tmp_path


def rebind(directory, filename, field, doc):
    data = encode(doc)
    (directory / filename).write_bytes(data)
    descriptor_file = directory / "descriptor.json"
    descriptor = json.loads(descriptor_file.read_bytes())
    descriptor[field] = sha(data)
    descriptor_file.write_bytes(encode(descriptor))
    return sha(descriptor_file.read_bytes())


@pytest.mark.parametrize(
    "case",
    [
        *(
            ("payload.json", True, field, None, "expected a value for " + field)
            for field in ["digest", "application", "revision", "stage"]
        ),
        (
            "payload.json",
            True,
            "path",
            "manifests/0001.json",
            "invalid retained manifest path",
        ),
        ("payload.json", False, "members", [0], "expected objects for members"),
        ("payload.json", False, "stages", [False], "expected names for stages"),
        ("payload.json", False, "target", False, "expected object for target"),
        (
            "payload.json",
            False,
            "deployRevision",
            None,
            "expected a value for deployRevision",
        ),
        (
            "payload.json",
            False,
            "applications",
            {},
            "expected objects for applications",
        ),
        (
            "payload.json",
            False,
            "runtimeTemplates",
            1,
            "expected object for runtimeTemplates",
        ),
        ("delivery.json", False, "inputs", {}, "expected objects for inputs"),
        (
            "delivery.json",
            False,
            "contracts",
            [False],
            "expected objects for contracts",
        ),
    ],
)
def test_digest_bound_schema_refusals_identify_invalid_field(retained_workload, case):
    filename, member, field, value, reason = case
    path = retained_workload
    stored = json.loads((path / filename).read_bytes())
    obj = stored["members"][0] if member else stored
    obj[field] = value
    expected = rebind(
        path,
        filename,
        "payload" if filename == "payload.json" else "classification",
        stored,
    )
    with pytest.raises(Refused) as refused:
        verify(path, expected)
    assert str(refused.value) == reason


@pytest.mark.parametrize(
    "manifest,reason",
    [
        (
            {"kind": "Secret", "metadata": {}, "stringData": {"key": "private"}},
            "private Secret data must be supplied through the external handoff",
        ),
        (
            {"kind": "Secret", "metadata": {}, "data": {"key": "sample"}},
            "private Secret data must be supplied through the external handoff",
        ),
        ({"kind": "ConfigMap", "metadata": False}, "expected object for metadata"),
        (
            {"kind": "ConfigMap", "metadata": {"annotations": False}},
            "expected object for annotations",
        ),
        (
            {
                "kind": "ConfigMap",
                "metadata": {
                    "annotations": {
                        "kubectl.kubernetes.io/last-applied-configuration": ""
                    }
                },
            },
            "remove last-applied snapshots before publication",
        ),
    ],
)
def test_unsafe_manifest_is_refused_even_inside_rebound_bundle(
    retained_workload, manifest, reason
):
    path = retained_workload
    data = encode(manifest)
    (path / "manifests/0000.json").write_bytes(data)
    payload = json.loads((path / "payload.json").read_bytes())
    payload["members"][0]["digest"] = sha(data)
    expected = rebind(path, "payload.json", "payload", payload)
    with pytest.raises(Refused) as refused:
        verify(path, expected)
    assert str(refused.value) == reason


@pytest.mark.parametrize(
    "damage,reason",
    [
        ("missing", "missing or invalid bundle member: manifests/0000.json"),
        ("symlink-directory", "missing or invalid bundle member: manifests/0000.json"),
        ("digest", "digest mismatch: manifests/0000.json"),
        ("extra", "unexpected retained manifest"),
        ("format", "unsupported release descriptor"),
        ("unexpected", "unexpected bundle contents"),
        ("derived", "published handoff differs from the retained requirements"),
        ("expected", "supply the expected sha256 descriptor digest"),
    ],
)
def test_operator_can_locate_rejected_member(retained_workload, damage, reason):
    path = retained_workload
    expected = sha((path / "descriptor.json").read_bytes())
    manifest = path / "manifests/0000.json"
    if damage == "missing":
        manifest.unlink()
    elif damage == "symlink-directory":
        moved = path.parent / "moved"
        manifest.parent.rename(moved)
        manifest.parent.symlink_to(moved, target_is_directory=True)
    elif damage == "extra":
        (manifest.parent / "extra").touch()
    elif damage == "digest":
        manifest.write_bytes(b"{}")
    elif damage == "unexpected":
        (path / "extra").touch()
    elif damage == "expected":
        expected = "sha256:abcd"
    elif damage == "derived":
        expected = rebind(path, "handoff.json", "handoff", {})
    else:
        descriptor = path / "descriptor.json"
        doc = json.loads(descriptor.read_bytes())
        doc["extra"] = "extra"
        descriptor.write_bytes(encode(doc))
        expected = sha(descriptor.read_bytes())
    with pytest.raises(Refused) as refused:
        verify(path, expected)
    assert refused.value.code is Code.BUNDLE
    assert str(refused.value) == reason


@pytest.mark.parametrize(
    "kind,name", [("ConfigMap", "settings"), ("Deployment", "control")]
)
@pytest.mark.parametrize("invalid", [[], {}, None, False, "", "   "])
def test_retained_namespace_refusal_identifies_resource(
    retained_workload, kind, name, invalid
):
    from test_runtime_contract import DEPLOY, POLICY

    directory = retained_workload
    index = json.loads((directory / "payload.json").read_bytes())
    index["runtimeTemplates"] = POLICY
    member = index["members"][0]
    manifest = {
        **(DEPLOY if kind == "Deployment" else {}),
        "apiVersion": "v1" if kind == "ConfigMap" else "apps/v1",
        "kind": kind,
        "metadata": {"name": name, "namespace": invalid},
    }
    data = encode(manifest)
    (directory / member["path"]).write_bytes(data)
    member["digest"] = sha(data)
    digest = rebind(directory, "payload.json", "payload", index)

    with pytest.raises(Refused) as refused:
        verify(directory, digest)
    assert refused.value.code is Code.INVENTORY
    assert refused.value.location == f"control@{'a' * 40} {kind}/{name}"
    assert "namespace" in str(refused.value)


@pytest.mark.parametrize("invalid", [[], {}, None, False, "", "   "])
def test_bad_fallback_namespace_locates_retained_index_member(
    retained_workload, invalid
):
    directory = retained_workload
    index = json.loads((directory / "payload.json").read_bytes())
    index["members"][0]["namespace"] = invalid
    expected = rebind(directory, "payload.json", "payload", index)
    with pytest.raises(Refused) as refused:
        verify(directory, expected)
    assert refused.value.code is Code.BUNDLE
    assert refused.value.location == "manifests/0000.json"
    assert "namespace" in str(refused.value)
