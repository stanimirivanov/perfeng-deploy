"""Reproduce the control and candidate builds for the PR #72 disclosure review."""

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

import pytest

SOURCE = "bed61dfaaa62dd968e38b746abe306fb8568c38e"
ORIGINAL = "sha256:0772fac626bf8ff78f5ed0a5ab48ac218eabaace34d1560b8b9f1cc8a8890327"
PROPOSED = "sha256:4604a48abd071ae40a4556a27627216d8298172fda9a679d91b2b63a33beea2f"
PACKAGE = "stanimirivanov/perfeng-deploy"
REPO = Path(__file__).resolve().parents[1]
BUILDER = f"https://github.com/{PACKAGE}/.github/workflows/publish.yml@refs/heads/main"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def require_build_tools():
    packer = Path(os.environ.get("PACKER_PYTHON", ""))
    if (
        not packer.is_absolute()
        or not packer.is_file()
        or not os.access(packer, os.X_OK)
    ):
        pytest.fail(
            "Set PACKER_PYTHON to the absolute pinned publisher Python executable"
        )
    for tool in ("git", "helm", "kubectl"):
        if shutil.which(tool) is None:
            pytest.fail(f"Missing build prerequisite on PATH: {tool}")
    sources = os.environ.get("PERFENG_SOURCES")
    for name in ("perfeng-environment", "perfeng-k8s"):
        if not sources or not (Path(sources) / name).is_dir():
            pytest.fail(f"Set PERFENG_SOURCES to the directory containing {name}")


def build(source, destination, expected):
    def cli(*args):
        return subprocess.check_output(
            [os.environ["PACKER_PYTHON"], "-P", "-B", "-m", "handoff", *args],
            cwd=REPO,
            env={"PATH": os.environ["PATH"], "PYTHONPATH": str(source)},
            timeout=180,
        )

    result = cli(
        "publish",
        "--format",
        "oci",
        "--release",
        SOURCE,
        "--sources",
        os.environ["PERFENG_SOURCES"],
        "--output",
        destination,
    )
    assert result.decode().strip() == expected
    cli("verify", destination, expected)
    return cli("provenance-predicate", destination, expected, "--builder", BUILDER)


def contents(layout, descriptor):
    def blob(ref):
        data = (layout / "blobs/sha256" / ref.removeprefix("sha256:")).read_bytes()
        assert digest(data) == ref
        return data

    manifest = json.loads(blob(descriptor))
    config = json.loads(blob(manifest["config"]["digest"]))
    files = {}
    manifests = {}
    for role in ("installer", "enrollment", "workload"):
        ref = descriptor if role == "installer" else config[role].split("@")[1]
        manifests["oci-manifest", role] = blob(ref)
        manifest = json.loads(manifests["oci-manifest", role])
        layer = blob(manifest["layers"][0]["digest"])
        with tarfile.open(fileobj=io.BytesIO(layer), mode="r:gz") as archive:
            for member in archive:
                files[role, member.name] = archive.extractfile(member).read()
    return config, files, manifests


def inventory(old, new):
    rows = ["artifact\tmember\told_sha256\tnew_sha256\tnew_bytes"]
    for role, name in sorted(old):
        a, b = old[role, name], new[role, name]
        rows.append(f"{role}\t{name}\t{digest(a)}\t{digest(b)}\t{len(b)}")
    return "\n".join(rows) + "\n"


def check_members(old, new, enrollment):
    assert old.keys() == new.keys() and len(new) == 51
    changed = {key for key in old if old[key] != new[key]}
    index = json.loads(old["installer", "payload.json"])
    repo_url = "oci://ghcr.io/" + PACKAGE + "/argo"
    expected_changes = {
        ("installer", p) for p in ("root.json", "payload.json", "handoff.json")
    }
    children = set()
    for row in index["members"]:
        key = (row["artifact"], row["path"])
        if key[0] != "enrollment":
            continue
        app = json.loads(old[key])
        if app["kind"] == "Application":
            children.add(app["metadata"]["name"])
            app["spec"]["source"]["repoURL"] = repo_url
            assert json.loads(new[key]) == app
            row["digest"] = digest(new[key])
            expected_changes.add(key)
    assert len(children) == 7
    assert changed == expected_changes
    assert json.loads(new["installer", "payload.json"]) == index
    root = json.loads(old["installer", "root.json"])
    root["spec"]["source"].update(repoURL=repo_url, targetRevision=enrollment)
    assert json.loads(new["installer", "root.json"]) == root
    handoff = json.loads(old["installer", "handoff.json"])
    handoff["release"]["payloadDigest"] = digest(new["installer", "payload.json"])
    assert json.loads(new["installer", "handoff.json"]) == handoff


def test_rebuild_classified_checkout(tmp_path):
    require_build_tools()
    archive = subprocess.check_output(["git", "archive", SOURCE, "src"], cwd=REPO)
    with tarfile.open(fileobj=io.BytesIO(archive)) as files:
        files.extractall(tmp_path, filter="data")
    source = tmp_path / "src"
    before, after = tmp_path / "before", tmp_path / "after"
    old_predicate = build(source, before, ORIGINAL)
    policy_bytes = (REPO / "qualification/checkout-packages.json").read_bytes()
    policy = json.loads(policy_bytes)
    assert policy == {"releases": PACKAGE + "/releases", "argo": PACKAGE + "/argo"}
    (source / "handoff/registry/packages.json").write_bytes(policy_bytes)
    new_predicate = build(source, after, PROPOSED)
    repeat_predicate = build(source, tmp_path / "repeat", PROPOSED)
    assert repeat_predicate == new_predicate == old_predicate
    assert (
        digest(new_predicate)
        == "sha256:57b9eea8ac67812474ee734d64f446826706def10a6818c395df60b16b8c5a2c"
    )
    old_config, old_files, old_manifests = contents(before, ORIGINAL)
    new_config, new_files, new_manifests = contents(after, PROPOSED)
    workload = old_config["workload"].split("@")[1]
    enrollment = new_config["enrollment"].split("@")[1]
    public = "ghcr.io/" + policy["argo"] + "@"
    assert new_config == dict(
        old_config, workload=public + workload, enrollment=public + enrollment
    )
    check_members(old_files, new_files, enrollment)
    receipt = REPO / "qualification/checkout-disclosure.tsv"
    assert (
        inventory(old_files | old_manifests, new_files | new_manifests)
        == receipt.read_text()
    )
