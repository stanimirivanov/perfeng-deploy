"""Prove pinned ORAS copies the complete release graph by OCI manifest digest."""

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import tarfile
import subprocess
import sys

from acquisition_graph import Graph

import pytest
import yaml

from handoff.oci_release import build_layout
from checkout_fixtures import release

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/publish.yml"


ACTION = WORKFLOW.parents[1] / "actions/stage-candidate/action.yml"


BUILD = WORKFLOW.parents[1] / "actions/build-candidate/action.yml"


def test_publication_requires_protected_qualified_main():
    workflow = yaml.safe_load(WORKFLOW.read_text())
    dispatch = workflow[True]["workflow_dispatch"]["inputs"]
    assert set(dispatch) == {"reproduce_only", "sign_only"}
    assert dispatch["reproduce_only"]["type"] == "boolean"
    assert dispatch["reproduce_only"]["default"] is False
    rehearsal = workflow["jobs"]["reproduce"]
    assert rehearsal["permissions"] == {"contents": "read"}
    assert rehearsal["if"] == (
        "github.repository == 'stanimirivanov/perfeng-deploy' && "
        "github.ref == 'refs/heads/main' && github.ref_protected && inputs.reproduce_only && !inputs.sign_only"
    )
    checkout, stage_policy, build, summary = rehearsal["steps"]
    assert stage_policy == {
        "name": "Build the Kubernetes preparation Job validator",
        "uses": "./.github/actions/stage-preparation-policy",
    }
    assert checkout["with"]["ref"] == "${{ github.sha }}"
    assert build == {
        "name": "Build the unsigned OCI layout and provenance",
        "uses": "./.github/actions/build-candidate",
        "with": {"source": "selected-release"},
    }
    assert "GITHUB_STEP_SUMMARY" in summary["run"]
    job = workflow["jobs"]["publish"]
    assert job["environment"] == "release-publisher"
    assert job["if"] == (
        "github.repository == 'stanimirivanov/perfeng-deploy' && "
        "github.ref == 'refs/heads/main' && github.ref_protected && !inputs.reproduce_only && !inputs.sign_only"
    )
    gate = job["steps"][0]
    assert gate["env"]["QUALIFIED"] == "${{ vars.PERFENG_GHCR_PUBLICATION_QUALIFIED }}"
    assert gate["run"] == 'test "$QUALIFIED" = true'
    assert job["steps"][2:] == [
        stage_policy,
        {
            "name": "Publish and verify the signed candidate in private staging",
            "uses": "./.github/actions/stage-candidate",
            "with": {"source": "selected-release"},
        },
    ]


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
    fixture = Graph()
    check_archive(tmp_path, fixture.objects, fixture.stream(), fixture.roots)


@pytest.mark.integration
def test_oras_reads_approved_anonymous_archive(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from acquisition_wire import Response
    from checkout_fixtures import fixture_checkout
    from handoff.acquire import acquire
    from handoff.registry import Registry
    from handoff.trust import resolve_approval

    digest, objects, _ = fixture_checkout(tmp_path, monkeypatch, "real", None)
    approval = resolve_approval(tmp_path, digest)
    roots = approval.descriptor, approval.bundle

    @contextmanager
    def get(url, headers):
        assert "Authorization" not in headers
        with Response(200, objects[url]) as response:
            yield response

    stream = io.BytesIO()
    acquire(Registry.anonymous_checkout(get), stream, *roots)
    check_archive(tmp_path / "roundtrip", objects, stream.getvalue(), roots)


def check_archive(layout, objects, stream, roots):
    oras = shutil.which("oras")
    if oras is None:
        pytest.skip("CI stages checksum-pinned ORAS 1.3.0")
    env = {"HOME": str(layout), "PATH": os.defpath}
    version = subprocess.check_output([oras, "version"], text=True, env=env, timeout=10)
    assert version.splitlines()[0].split() == ["Version:", "1.3.0"]
    blobs = layout / "blobs/sha256"
    blobs.mkdir(parents=True)
    expected = {}
    descriptors = []
    for url, data in objects.items():
        kind, digest = url.rsplit("/", 2)[-2:]
        expected["blobs/sha256/" + digest[7:]] = data
        if kind == "manifests":
            descriptors.append(
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "size": len(data),
                    "digest": digest,
                }
            )
    assert stream.endswith(bytes(1024))
    with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as archive:
        assert sorted(archive.getnames()) == sorted(expected)
        for entry in archive:
            assert entry.isfile() and entry.mode == 0o400 and entry.mtime == 0
            raw = archive.extractfile(entry).read()
            assert raw == expected[entry.name]
            assert entry.name == "blobs/sha256/" + hashlib.sha256(raw).hexdigest()
            (layout / entry.name).write_bytes(raw)
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (layout / "index.json").write_text(
        json.dumps({"schemaVersion": 2, "manifests": descriptors})
    )
    check_original_objects(oras, env, layout, objects, roots)


def check_original_objects(oras, env, layout, objects, roots):
    manifests = {}
    for url, data in objects.items():
        kind, digest = url.rsplit("/", 2)[-2:]
        fetched = subprocess.check_output(
            [
                oras,
                kind.removesuffix("s"),
                "fetch",
                "--oci-layout",
                f"{layout}@{digest}",
                "--output",
                "-",
            ],
            env=env,
            timeout=10,
        )
        assert fetched == data
        if kind == "manifests":
            manifests[digest] = fetched
    descriptor, proof = (ref.split("@")[1] for ref in roots)
    subject = json.loads(manifests[proof])["subject"]
    assert subject["digest"] == descriptor
    assert subject["size"] == len(manifests[descriptor])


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
    action = yaml.safe_load(ACTION.read_text())
    command = next(
        step["run"]
        for step in action["runs"]["steps"]
        if step.get("name", "").startswith("Stage and verify workload")
    )
    env = dict(
        os.environ,
        PATH=f"{tmp_path}:{os.environ['PATH']}",
        REAL=real,
        ARGO_STORE=str(argo),
        RELEASE_STORE=str(releases),
        D=digest,
        ARGO="ghcr.io/test/staged-argo",
        RETAINED_ARGO=config["workload"].split("@")[0],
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
    from acquisition_wire import ARGO, RELEASES, ref, sha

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
    from checkout_fixtures import evidence

    layout = tmp_path / "candidate"
    inputs = release()
    inputs.selection["enrollmentProject"] = "perfeng-checkout-439"
    d = build_layout(inputs, layout)
    pkg = "ghcr.io/stanimirivanov/registry-qualification-a-retained/releases"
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
    steps = yaml.safe_load(ACTION.read_text())["runs"]["steps"]
    summaries = [step for step in steps if "GITHUB_STEP_SUMMARY" in step.get("run", "")]
    (step,) = summaries
    assert step["env"]["P"] == "${{ steps.provenance.outputs.digest }}"
    commands = step["run"].splitlines()
    assert commands[:2] == [
        "set -euo pipefail",
        '.venv/bin/python -m handoff check-staged --descriptor "$RETAINED_RELEASES@$D" --bundle "$RETAINED_RELEASES@$P"',
    ]


def test_fixture_workflow_uses_protected_candidate_destinations():
    job = yaml.safe_load((WORKFLOW.parent / "qualify-candidate.yml").read_text())
    assert job[True] == {"workflow_dispatch": None}
    steps = job["jobs"]["publish"]["steps"]
    assert "github.ref_protected" in job["jobs"]["publish"]["if"]
    assert steps[0]["run"] == 'test "$QUALIFIED" != true'
    assert steps[-1] == {
        "name": "Publish and verify the signed candidate in private staging",
        "uses": "./.github/actions/stage-candidate",
        "with": {"source": "qualification-fixture"},
    }
    assert job["jobs"]["publish"]["environment"] == "release-publisher"
    actions = yaml.safe_load(ACTION.read_text())["runs"]["steps"]
    build = next(
        s["run"]
        for s in yaml.safe_load(BUILD.read_text())["runs"]["steps"]
        if s.get("name") == "Build the selected OCI release"
    )
    for role, name in (("ARGO", "argo"), ("RELEASES", "releases")):
        assert f'stage_{name}=ghcr.io/$(jq -er .{name} "$policy/staging.json")' in build
        assert f'"{role}=$stage_{name}"' in build
        assert f'"RETAINED_{role}=${name}"' in build
    checks = [s.get("name") for s in actions]
    assert checks.index("Require existing private candidate packages") < checks.index(
        "Authenticate to the qualified private packages"
    )


def layout_bytes(layout):
    return {
        path.relative_to(layout): path.read_bytes()
        for path in layout.rglob("*")
        if path.is_file()
    }


@pytest.mark.integration
def test_fixture_workflow_builds_enrolled_graph_and_unsigned_statement(tmp_path):
    from handoff.oci_release import verified_index
    from qualification import build_candidate
    from test_publication import clone, git

    if shutil.which("jq") is None:
        pytest.skip("the candidate build step requires jq")
    repo = tmp_path / "source"
    clone(WORKFLOW.parents[2], repo, "HEAD")
    (repo / ".venv").symlink_to(sys.prefix, target_is_directory=True)
    builder = "https://github.com/stanimirivanov/perfeng-deploy/.github/workflows/qualify-candidate.yml@refs/heads/main"
    steps = yaml.safe_load(BUILD.read_text())["runs"]["steps"]
    step = next(s for s in steps if s.get("name") == "Build the selected OCI release")
    job_env = tmp_path / "job-env"
    subprocess.run(
        ["bash", "-c", step["run"]],
        cwd=repo,
        env={
            "PATH": os.environ["PATH"],
            "GIT_ALLOW_PROTOCOL": "",
            "GITHUB_SHA": git(repo, "rev-parse", "HEAD"),
            "SOURCE": "qualification-fixture",
            "BUILDER": builder,
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_ENV": str(job_env),
        },
        check=True,
    )
    outputs = dict(line.split("=", 1) for line in job_env.read_text().splitlines())
    d = outputs["D"]
    layout = tmp_path / "layout"
    assert outputs["LAYOUT"] == str(layout)
    assert (
        d == "sha256:0e12d0177a9f12771fdc702fafe5357c8fd1032c5859fbd45536bf7e942e0d43"
    )
    assert (
        d
        == "sha256:"
        + hashlib.sha256((layout / "descriptor.json").read_bytes()).hexdigest()
    )
    repeat = tmp_path / "repeat"
    assert build_candidate(repo / "qualification/input.json", repeat) == d
    assert layout_bytes(repeat) == layout_bytes(layout)
    index = verified_index(layout, d)
    assert [row["artifact"] for row in index["members"]] == ["enrollment", "workload"]
    assert_fixture_statement(tmp_path, repo, d, builder, steps)

    actions = yaml.safe_load(ACTION.read_text())["runs"]["steps"]
    signing = next(step["run"] for step in actions if step.get("id") == "provenance")
    assert next(
        line for line in signing.splitlines() if "cosign attest-blob" in line
    ).endswith(" > /dev/null")


def assert_fixture_statement(tmp_path, repo, d, builder, steps):
    statement = json.loads((tmp_path / "statement.json").read_bytes())
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["predicateType"] == "https://slsa.dev/provenance/v1"
    assert statement["subject"] == [
        {
            "name": "ghcr.io/stanimirivanov/registry-qualification-a-retained/releases",
            "digest": {"sha256": d.removeprefix("sha256:")},
        }
    ]
    predicate = statement["predicate"]
    assert predicate["runDetails"]["builder"] == {"id": builder}
    build = predicate["buildDefinition"]
    assert build["buildType"].endswith("/qualification-fixture")
    source, resource, packer = build["resolvedDependencies"]
    revision = "cf701902739661e490c2efe1b491f17b0e0cd1a5"
    assert source == {
        "uri": "https://github.com/stanimirivanov/perfeng-deploy.git",
        "digest": {"gitCommit": revision},
    }
    fixture = subprocess.check_output(
        [
            "git",
            "--no-replace-objects",
            "cat-file",
            "blob",
            f"{revision}:qualification/input.json",
        ],
        cwd=repo,
    )
    assert resource == {
        "uri": f"https://github.com/stanimirivanov/perfeng-deploy/blob/{revision}/qualification/input.json",
        "digest": {"sha256": hashlib.sha256(fixture).hexdigest()},
    }
    pin = next(
        step["run"]
        for step in steps
        if step.get("name") == "Pin the release packer and compressor"
    )
    assert packer["uri"] in pin
    assert packer["digest"]["sha256"] in pin


@pytest.mark.parametrize("descriptor", ["sha256:BAD", "sha256:" + "a" * 64])
def test_fixture_workflow_refuses_wrong_descriptor_before_provenance(
    tmp_path, descriptor
):
    command = next(
        s["run"]
        for s in yaml.safe_load(BUILD.read_text())["runs"]["steps"]
        if s.get("name") == "Build the selected OCI release"
    )
    python = tmp_path / ".venv/bin/python"
    python.parent.mkdir(parents=True)
    python.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$1" >> calls\nprintf "%s\\n" "$DESCRIPTOR"\n'
    )
    python.chmod(0o700)
    result = subprocess.run(
        ["bash", "-c", command],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "GITHUB_SHA": "a" * 40,
            "SOURCE": "qualification-fixture",
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_ENV": str(tmp_path / "job-env"),
            "DESCRIPTOR": descriptor,
        },
        capture_output=True,
    )
    assert result.returncode == 1
    assert (tmp_path / "calls").read_text().splitlines() == [
        "qualification/candidate.py"
    ]
    assert not (tmp_path / "predicate.json").exists()
    assert not (tmp_path / "statement.json").exists()
    assert not (tmp_path / "job-env").exists()


@pytest.mark.parametrize("visibility,expected", [("private", 0), ("public", 1)])
def test_privacy_check_reads_the_actual_destination_pair(
    tmp_path, visibility, expected
):
    action = yaml.safe_load(ACTION.read_text())["runs"]["steps"]
    command = next(
        s["run"]
        for s in action
        if s.get("name") == "Require existing private candidate packages"
    )
    fake = tmp_path / "gh"
    fake.write_text(
        '#!/bin/sh\nset -eu\necho "$2" >> "$CALLS"\n'
        'case "$2" in\n */fixture%2Falpha) echo \'{"name":"fixture/alpha","visibility":"private"}\' ;;\n'
        '*/fixture%2Fbeta) printf \'{"name":"fixture/beta","visibility":"%s"}\\n\' "$VISIBILITY" ;;\n'
        "*) exit 7 ;;\nesac\n"
    )
    fake.chmod(0o700)
    calls = tmp_path / "calls"
    result = subprocess.run(
        ["bash", "-eu", "-c", command],
        env={
            **os.environ,
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "CALLS": str(calls),
            "ARGO": "ghcr.io/stanimirivanov/fixture/alpha",
            "RELEASES": "ghcr.io/stanimirivanov/fixture/beta",
            "VISIBILITY": visibility,
        },
    )
    assert result.returncode == expected
    assert calls.read_text().splitlines() == [
        "/users/stanimirivanov/packages/container/fixture%2F" + name
        for name in ("alpha", "beta")
    ]


def assert_unsigned_release(tmp_path, packages, revision):
    layout = tmp_path / "layout"
    raw = (layout / "descriptor.json").read_bytes()
    statement = json.loads((tmp_path / "statement.json").read_bytes())
    assert statement["subject"] == [
        {
            "name": "ghcr.io/" + packages["releases"],
            "digest": {"sha256": hashlib.sha256(raw).hexdigest()},
        }
    ]
    materials = statement["predicate"]["buildDefinition"]["resolvedDependencies"]
    assert [
        m["digest"]
        for m in materials
        if m["uri"] == "https://github.com/stanimirivanov/perfeng-deploy.git"
    ] == [{"gitCommit": revision}]
    config_digest = json.loads(raw)["config"]["digest"]
    config = json.loads((layout / "blobs/sha256" / config_digest[7:]).read_bytes())
    for role in ("enrollment", "workload"):
        name, digest = config[role].split("@")
        assert name == "ghcr.io/" + packages["argo"]
        assert (
            hashlib.sha256(
                (layout / "blobs/sha256" / digest[7:]).read_bytes()
            ).hexdigest()
            == digest[7:]
        )


@pytest.mark.integration
def test_unsigned_checkout_build_uses_only_attested_package_selection(tmp_path):
    from test_publication import clone, snapshot

    repo = tmp_path / "source"
    clone(WORKFLOW.parents[2], repo, "HEAD")
    selection = repo / "qualification/checkout-packages.json"
    packages = {
        "argo": "stanimirivanov/reviewed/argo",
        "releases": "stanimirivanov/reviewed/releases",
    }
    selection.write_text(json.dumps(packages))
    revision = snapshot(repo)
    # Both the candidate policy and the module resource in the working tree disagree with Git.
    for path in (selection, repo / "src/handoff/registry/packages.json"):
        path.write_text(
            '{"argo":"stanimirivanov/dirty/a","releases":"stanimirivanov/dirty/r"}'
        )
    (repo / ".venv").symlink_to(sys.prefix, target_is_directory=True)
    step = next(
        s
        for s in yaml.safe_load(BUILD.read_text())["runs"]["steps"]
        if s.get("name") == "Build the selected OCI release"
    )
    builder = "https://github.com/stanimirivanov/perfeng-deploy/.github/workflows/publish.yml@refs/heads/main"
    env = {
        "PATH": os.environ["PATH"],
        "PERFENG_SOURCES": os.environ["PERFENG_SOURCES"],
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_ENV": str(tmp_path / "job-env"),
        "SOURCE": "selected-release",
        "BUILDER": builder,
        "GITHUB_SHA": revision,
    }
    # The signing workflow runs at a later revision than the approved source.
    env["GITHUB_SHA"] = snapshot(repo)
    env["RELEASE_REVISION"] = revision
    subprocess.run(["bash", "-c", step["run"]], cwd=repo, env=env, check=True)
    assert_unsigned_release(tmp_path, packages, revision)

    # A working-tree copy cannot repair a missing committed policy.
    selection.unlink()
    env["GITHUB_SHA"] = snapshot(repo)
    del env["RELEASE_REVISION"]  # ordinary publication uses its workflow SHA
    selection.write_text(json.dumps(packages))
    missing = tmp_path / "missing-policy"
    missing.mkdir()
    env.update(RUNNER_TEMP=str(missing), GITHUB_ENV=str(missing / "job-env"))
    refused = subprocess.run(
        ["bash", "-c", step["run"]], cwd=repo, env=env, capture_output=True
    )
    assert refused.returncode != 0 and b"checkout-packages.json" in refused.stderr
    assert not (missing / "layout").exists()
    assert not (missing / "statement.json").exists()
    assert not (missing / "job-env").exists()
