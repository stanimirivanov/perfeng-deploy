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
