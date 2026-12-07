"""Prove pinned ORAS copies the complete release graph by OCI manifest digest."""

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import tarfile
import subprocess

from test_acquisition import Graph

import pytest
import yaml

from handoff.oci_release import build_layout
from test_oci_publication import release

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/publish.yml"


def test_publication_requires_protected_qualified_main():
    workflow = yaml.safe_load(WORKFLOW.read_text())
    assert workflow[True] == {"workflow_dispatch": None}
    job = workflow["jobs"]["publish"]
    assert job["environment"] == "release-publisher"
    assert job["if"] == (
        "github.repository == 'stanimirivanov/perfeng-deploy' && "
        "github.ref == 'refs/heads/main' && github.ref_protected"
    )
    gate = job["steps"][0]
    assert gate["env"]["QUALIFIED"] == "${{ vars.PERFENG_GHCR_PUBLICATION_QUALIFIED }}"
    assert gate["run"] == 'test "$QUALIFIED" = true'


@pytest.mark.integration
def test_oras_round_trip_each_typed_root_and_referenced_blobs(tmp_path):
    oras = shutil.which("oras")
    if oras is None:
        pytest.skip("CI stages checksum-pinned ORAS 1.3.0")
    assert "1.3.0" in subprocess.check_output([oras, "version"], text=True)
    layout = tmp_path / "layout"
    digest = build_layout(release(), layout)
    descriptor = json.loads((layout / "descriptor.json").read_bytes())
    blobs = layout / "blobs/sha256"
    config = json.loads((blobs / descriptor["config"]["digest"][7:]).read_bytes())
    refs = [
        config["workload"].split("@")[1],
        config["enrollment"].split("@")[1],
        digest,
    ]
    for role, ref in zip(("workload", "enrollment", "installer"), refs, strict=True):
        copy = tmp_path / role
        subprocess.run(
            [
                oras,
                "cp",
                "--from-oci-layout",
                "--to-oci-layout",
                f"{layout}@{ref}",
                f"{copy}:retained",
            ],
            check=True,
        )
        manifest = subprocess.check_output(
            [oras, "manifest", "fetch", "--oci-layout", f"{copy}@{ref}"]
        )
        assert "sha256:" + hashlib.sha256(manifest).hexdigest() == ref
        doc = json.loads(manifest)
        for obj in [doc["config"], *doc["layers"]]:
            output = tmp_path / "fetched"
            subprocess.run(
                [
                    oras,
                    "blob",
                    "fetch",
                    "--oci-layout",
                    f"{copy}@{obj['digest']}",
                    "--output",
                    output,
                ],
                check=True,
            )
            data = output.read_bytes()
            assert len(data) == obj["size"]
            assert data == (blobs / obj["digest"][7:]).read_bytes()


@pytest.mark.integration
def test_oras_and_acquisition_reader_return_same_original_object_bytes(tmp_path):
    oras = shutil.which("oras")
    if oras is None:
        pytest.skip("CI stages checksum-pinned ORAS 1.3.0")
    fixture = Graph()
    blobs = tmp_path / "blobs/sha256"
    blobs.mkdir(parents=True)
    descriptors = []
    types = {}
    for url, data in fixture.objects.items():
        kind, digest = url.rsplit("/", 2)[-2:]
        (blobs / digest[7:]).write_bytes(data)
        types[digest] = kind
        if kind == "manifests":
            descriptors.append(
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "size": len(data),
                    "digest": digest,
                }
            )
    (tmp_path / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (tmp_path / "index.json").write_text(
        json.dumps({"schemaVersion": 2, "manifests": descriptors})
    )
    with tarfile.open(fileobj=io.BytesIO(fixture.stream())) as archive:
        assert set(archive.getnames()) == {
            "blobs/sha256/" + digest[7:] for digest in types
        }
        for entry in archive:
            digest = "sha256:" + entry.name.split("/")[-1]
            role = "manifest" if types[digest] == "manifests" else "blob"
            fetched = subprocess.check_output(
                [
                    oras,
                    role,
                    "fetch",
                    "--oci-layout",
                    f"{tmp_path}@{digest}",
                    "--output",
                    "-",
                ]
            )
            assert fetched == archive.extractfile(entry).read()


@pytest.mark.integration
def test_workflow_rechecks_partial_publication_and_refuses_conflict(tmp_path):
    real = shutil.which("oras")
    if real is None:
        pytest.skip("CI stages checksum-pinned ORAS 1.3.0")
    layout = tmp_path / "layout"
    digest = build_layout(release(), layout)
    configs = json.loads((layout / "descriptor.json").read_bytes())
    config = json.loads(
        (layout / "blobs/sha256" / configs["config"]["digest"][7:]).read_bytes()
    )
    w_ref = config["workload"].split("@")[1]
    argo = tmp_path / "argo-store"
    releases = tmp_path / "release-store"
    tag = "sha256-" + digest[7:]
    # Seed only W under its exact protected name to model a lost response.
    subprocess.run(
        [
            real,
            "cp",
            "--from-oci-layout",
            "--to-oci-layout",
            f"{layout}@{w_ref}",
            f"{argo}:{tag}-workload",
        ],
        check=True,
    )
    (releases / "blobs/sha256").mkdir(parents=True)
    (releases / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (releases / "index.json").write_text('{"schemaVersion":2,"manifests":[]}')
    install_local_oras_transport(tmp_path)
    attempts = tmp_path / "writes"
    workflow = yaml.safe_load(WORKFLOW.read_text())
    command = next(
        step["run"]
        for step in workflow["jobs"]["publish"]["steps"]
        if step.get("name", "").startswith("Retain and verify workload")
    )
    env = dict(
        os.environ,
        PATH=f"{tmp_path}:{os.environ['PATH']}",
        REAL=real,
        ARGO_STORE=str(argo),
        RELEASE_STORE=str(releases),
        D=digest,
        ARGO=config["workload"].split("@")[0],
        RELEASES="ghcr.io/test/releases",
        LAYOUT=str(layout),
        WRITES=str(attempts),
        RUNNER_TEMP=str(tmp_path),
    )
    subprocess.run(["bash", "-eu", "-c", command], env=env, check=True)
    assert attempts.read_text().splitlines() == [
        f"{argo}:{tag}-enrollment",
        f"{releases}:{tag}-installer",
    ]
    attempts.write_text("")
    subprocess.run(["bash", "-eu", "-c", command], env=env, check=True)
    assert not attempts.read_text()
    # Corrupt the tag in our disposable store. The actual workflow must stop
    # before trying to replace the conflicting workload, even on a writable store.
    subprocess.run(
        [
            real,
            "cp",
            "--from-oci-layout",
            "--to-oci-layout",
            f"{layout}@{digest}",
            f"{argo}:{tag}-workload",
        ],
        check=True,
    )
    result = subprocess.run(["bash", "-eu", "-c", command], env=env, check=False)
    assert result.returncode != 0
    assert not attempts.read_text()


def install_local_oras_transport(tmp_path):
    wrapper = tmp_path / "oras"
    wrapper.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
args=()
for arg in "$@"; do
  arg=${arg/"$ARGO"/"$ARGO_STORE"}
  args+=("${arg/"$RELEASES"/"$RELEASE_STORE"}")
done
case "$1" in
  repo) exec "$REAL" repo tags --oci-layout "${args[2]}" ;;
  resolve) exec "$REAL" resolve --oci-layout "${args[1]}" ;;
  cp)
    if [[ "$2" == --from-oci-layout ]]; then echo "${args[3]}" >> "$WRITES"; fi
    exec "$REAL" cp --from-oci-layout --to-oci-layout "${args[2]}" "${args[3]}" ;;
esac
exit 1
"""
    )
    wrapper.chmod(0o700)


def retained_registry(layout, descriptor, bundle, proof):
    from test_acquisition import ARGO, RELEASES, ref, sha

    fixture = Graph()
    fixture.objects.clear()
    d = (layout / "descriptor.json").read_bytes()
    d_doc = json.loads(d)
    blobs = layout / "blobs/sha256"
    config = json.loads((blobs / d_doc["config"]["digest"][7:]).read_bytes())
    for pkg, data in [
        (RELEASES, d),
        (ARGO, (blobs / config["workload"].split("@sha256:")[1]).read_bytes()),
        (ARGO, (blobs / config["enrollment"].split("@sha256:")[1]).read_bytes()),
        (RELEASES, proof),
    ]:
        manifest = json.loads(data)
        base = f"https://ghcr.io/v2/{pkg}/"
        fixture.objects[base + "manifests/" + sha(data)] = data
        for item in [manifest["config"], *manifest["layers"]]:
            digest = item["digest"]
            fixture.objects[base + "blobs/" + digest] = (
                bundle if digest == sha(bundle) else (blobs / digest[7:]).read_bytes()
            )
    fixture.roots = (ref(RELEASES, descriptor), ref(RELEASES, sha(proof)))
    return fixture


@pytest.mark.parametrize(
    "change", ["unchanged", "subject_size", "layer_size", "extra_field"]
)
def test_publication_readback_rejects_bad_envelope_around_valid_signature(
    tmp_path, change
):
    from handoff import Refused
    from handoff.oci_release import verified_index
    from test_delivery import evidence

    layout = tmp_path / "candidate"
    inputs = release()
    inputs.selection["enrollmentProject"] = "perfeng-checkout-439"
    d = build_layout(inputs, layout)
    pkg = "ghcr.io/stanimirivanov/registry-qualification-a/releases"
    bundle, proof = evidence(layout, verified_index(layout, d), pkg, d, "real")
    # Keep D and the actual Fulcio/Rekor-signed bundle bytes fixed. Recompute
    # only the OCI referrer digest after changing its unsigned descriptors.
    manifest = json.loads(proof)
    if change == "subject_size":
        manifest["subject"]["size"] += 1
    elif change == "layer_size":
        manifest["layers"][0]["size"] += 1
    elif change == "extra_field":
        manifest["layers"][0]["urls"] = ["https://example.invalid/proof"]
    registry = retained_registry(layout, d, bundle, json.dumps(manifest).encode())
    if change == "unchanged":
        registry.stream()
    else:
        with pytest.raises(Refused):
            registry.stream()


def test_candidate_summary_requires_successful_installer_readback():
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["publish"]["steps"]
    summaries = [step for step in steps if "GITHUB_STEP_SUMMARY" in step.get("run", "")]
    (step,) = summaries
    assert step["env"]["P"] == "${{ steps.provenance.outputs.digest }}"
    commands = step["run"].splitlines()
    assert commands[:2] == [
        "set -euo pipefail",
        '.venv/bin/python -m handoff acquire-stream --descriptor "$RELEASES@$D" --bundle "$RELEASES@$P" | wc -c >/dev/null',
    ]
