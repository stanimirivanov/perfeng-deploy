"""Public OCI producer contract for the installer and Argo artifacts."""

from copy import deepcopy
import hashlib
import io
import json
import tarfile

import pytest

from handoff import Refused
from handoff.models import Record, ReleaseInputs
from handoff.oci_release import build_layout


def application(name):
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {"name": name, "namespace": "argocd"},
        "spec": {
            "project": "workload",
            "source": {"repoURL": "https://example.test/a.git"},
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": "work",
            },
        },
    }


def release():
    revision = "a" * 40
    root = application("root")
    child = application("service")
    resource = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "sentinel"},
    }
    return ReleaseInputs(
        root,
        {
            "enrollmentProject": "workload",
            "target": {"kubeVersion": "1.35.0", "apiVersions": ["v1"]},
            "stages": ["root", "workloads"],
            "runtimeTemplates": {
                "deployment": "control-plane",
                "namespaceEnv": "NAMESPACE",
                "volume": "registry",
                "pathPrefix": "jobs/",
            },
        },
        {"inputs": [], "contracts": []},
        revision,
        [
            Record("root", revision, "root", "work", child),
            Record("service", revision, "workloads", "work", resource),
        ],
        [],
        [
            dict(
                name=name,
                namespace="work",
                stage=stage,
                source="charts/demo",
                repository="https://example.test/a.git",
                revision=revision,
            )
            for name, stage in [("root", "root"), ("service", "workloads")]
        ],
    )


def content(layout, digest):
    data = (layout / "blobs/sha256" / digest.split(":")[1]).read_bytes()
    assert "sha256:" + hashlib.sha256(data).hexdigest() == digest
    return data


def layer(layout, doc):
    data = content(layout, doc["layers"][0]["digest"])
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        return {
            member.name: json.load(archive.extractfile(member)) for member in archive
        }


def test_deterministic_layout_and_consumer_bindings(tmp_path):
    inputs = release()
    output = tmp_path / "a"
    digest = build_layout(inputs, output)
    assert build_layout(deepcopy(inputs), tmp_path / "b") == digest
    descriptor = json.loads(content(output, digest))
    assert json.loads((output / "descriptor.json").read_bytes()) == descriptor
    installer = layer(output, descriptor)
    config = json.loads(content(output, descriptor["config"]["digest"]))
    enrollment = layer(
        output, json.loads(content(output, config["enrollment"].split("@")[1]))
    )
    workload = layer(
        output, json.loads(content(output, config["workload"].split("@")[1]))
    )
    assert list(enrollment) == ["root/0000.json"]
    assert list(workload) == ["apps/service/0001.json"]
    assert (
        installer["root.json"]["spec"]["source"]["targetRevision"]
        == config["enrollment"].split("@")[1]
    )
    assert (
        enrollment["root/0000.json"]["spec"]["source"]["targetRevision"]
        == config["workload"].split("@")[1]
    )
    assert enrollment["root/0000.json"]["spec"]["source"]["path"] == "apps/service"
    assert installer["handoff.json"]["requirements"] == []
    assert installer["sbom.json"]["bomFormat"] == "CycloneDX"


@pytest.mark.parametrize("role", ["workload", "enrollment", "installer"])
@pytest.mark.parametrize("bad", ["secret", "hook"])
def test_refuse_unpublishable_content_before_output(tmp_path, role, bad):
    inputs = release()
    doc = deepcopy(inputs.graph[-1].manifest)
    if bad == "secret":
        doc.update(kind="Secret", stringData={"sensitive": "synthetic"})
    else:
        doc["metadata"]["annotations"] = {"helm.sh/hook": "pre-install"}
    stage = "root" if role == "enrollment" else "workloads"
    record = Record(
        "root" if stage == "root" else "service", inputs.revision, stage, "work", doc
    )
    (inputs.native if role == "installer" else inputs.graph).append(record)
    with pytest.raises(Refused):
        build_layout(inputs, tmp_path / "bad")
    assert not (tmp_path / "bad").exists()


def test_explicit_project_is_required_for_oci(tmp_path):
    inputs = release()
    inputs.selection["enrollmentProject"] = "default"
    with pytest.raises(Refused, match="non-default"):
        build_layout(inputs, tmp_path / "layout")
    del inputs.selection["enrollmentProject"]
    with pytest.raises(Refused, match="project name"):
        build_layout(inputs, tmp_path / "layout")


def test_only_selected_project_is_supplied_by_target(tmp_path):
    inputs = release()
    project = {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "AppProject",
        "metadata": {"name": "other"},
    }
    inputs.graph.insert(0, Record("root", inputs.revision, "root", "work", project))
    with pytest.raises(Refused, match="unsupported root enrollment"):
        build_layout(inputs, tmp_path / "layout")
    project["metadata"]["name"] = "workload"
    with pytest.raises(Refused, match="project digest"):
        build_layout(inputs, tmp_path / "layout")
    raw = json.dumps(project, sort_keys=True, indent=2).encode() + b"\n"
    inputs.selection["externalizedProjectDigest"] = (
        "sha256:" + hashlib.sha256(raw).hexdigest()
    )
    identity = build_layout(inputs, tmp_path / "layout")
    assert identity
    with pytest.raises(Refused, match="new output directory"):
        build_layout(inputs, tmp_path / "layout")


def test_refuse_mutable_workload_image(tmp_path):
    inputs = release()
    manifest = inputs.graph[-1].manifest
    manifest.update(
        kind="Pod",
        spec={"containers": [{"name": "consumer", "image": "busybox:latest"}]},
    )
    with pytest.raises(Refused, match="immutable container image"):
        build_layout(inputs, tmp_path / "layout")
    assert not (tmp_path / "layout").exists()


def test_sbom_links_only_selected_immutable_component_evidence(tmp_path):
    inputs = release()
    material = "https://example.test/a.git@" + inputs.revision + ":charts/demo"
    evidence = "oci://ghcr.io/example/chart-sbom@sha256:" + "f" * 64
    inputs.selection["componentSboms"] = {material: evidence}
    output = tmp_path / "a"
    d = build_layout(inputs, output)
    installer = layer(output, json.loads(content(output, d)))
    component = next(
        c for c in installer["sbom.json"]["components"] if c["bom-ref"] == material
    )
    assert {"type": "bom", "url": evidence} in component["externalReferences"]
    for bad in [
        {"unselected": evidence},
        {material: "oci://ghcr.io/example/chart-sbom:latest"},
    ]:
        inputs.selection["componentSboms"] = bad
        with pytest.raises(Refused, match="component SBOM"):
            build_layout(inputs, tmp_path / "bad")


@pytest.mark.integration
def test_cli_builds_selected_candidate_and_verifies_without_producers(
    tmp_path, monkeypatch, capfd
):
    import os
    from pathlib import Path
    from handoff.cli import main
    from test_publication import git

    repo = next(
        parent
        for parent in Path(__file__).resolve().parents
        if (parent / ".git").exists()
    )
    revision = git(repo, "rev-parse", "HEAD")
    output = tmp_path / "layout"
    assert (
        main(
            [
                "publish",
                "--format",
                "oci",
                "--release",
                revision,
                "--sources",
                os.environ["PERFENG_SOURCES"],
                "--output",
                str(output),
            ]
        )
        == 0
    )
    digest = capfd.readouterr().out.strip()
    descriptor = json.loads(content(output, digest))
    installer = layer(output, descriptor)
    assert (
        sum(m["artifact"] == "installer" for m in installer["payload.json"]["members"])
        == 8
    )
    types = {c["type"] for c in installer["sbom.json"]["components"]}
    assert types == {"application", "file", "container"}
    monkeypatch.setenv("PATH", "")
    monkeypatch.delenv("PERFENG_SOURCES")
    monkeypatch.chdir(tmp_path)
    assert main(["verify", str(output), digest]) == 0
    assert json.loads(capfd.readouterr().out) == installer["handoff.json"]
    assert (
        main(
            [
                "provenance-predicate",
                str(output),
                digest,
                "--builder",
                "synthetic-builder",
            ]
        )
        == 0
    )
    predicate = json.loads(capfd.readouterr().out)
    assert predicate["runDetails"]["builder"] == {"id": "synthetic-builder"}
