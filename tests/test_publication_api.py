"""Verify the public publication API against the pinned source histories."""

import json
import os
import subprocess
from pathlib import Path
import pytest
from handoff import publish, verify, compare, Refused
from handoff.cli import main
from handoff.errors import Code
from test_publication import clone, snapshot

pytestmark = [pytest.mark.integration, pytest.mark.mutation]


def test_isolated_tools_and_reproducible_verification(tmp_path, monkeypatch, capfd):
    repo = next(
        parent
        for parent in Path(__file__).resolve().parents
        if (parent / ".git").exists()
    )
    # Historical V1 output must remain byte-identical across publisher revisions.
    revision = "8a1edbf9e043abbe1315f1f2d3c569217148f1e5"
    run = subprocess.run
    children = set()

    def inspected(args, **kwargs):
        env = kwargs["env"]
        assert env == {
            "PATH": os.environ["PATH"],
            "LANG": "C.UTF-8",
            "KUBECONFIG": os.devnull,
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        assert kwargs["timeout"] == 90
        assert kwargs["capture_output"] is True
        assert kwargs["check"] is True
        children.add(Path(args[0]).name)
        return run(args, **kwargs)

    monkeypatch.setattr(subprocess, "run", inspected)
    out = tmp_path / "publication"
    digest = publish(
        repo,
        revision,
        Path(os.environ["PERFENG_SOURCES"]),
        out,
        {"PATH": os.environ["PATH"], "GH_TOKEN": "canary", "EXTRA_CANARY": "canary"},
    )
    assert {"git", "helm", "kubectl"} <= children
    assert (
        digest
        == "sha256:f5f1d200c242ad160238918576cdace1f77302594cebf00d2237dadc57fa8f16"
    )
    assert verify(out, digest)["requirements"]
    assert compare(out, digest, out, digest) == {
        "added": [],
        "changed": [],
        "removed": [],
    }
    assert main(["verify", str(out), digest]) == 0
    assert capfd.readouterr().out.encode() == (out / "handoff.json").read_bytes()
    assert main(["compare", str(out), digest, str(out), digest]) == 0
    assert main(["--debug", "verify", str(out), "bad-digest"]) != 0
    assert Code.BUNDLE in capfd.readouterr().err
    with pytest.raises(Refused):
        publish(repo, revision, tmp_path, out, {})


def test_publication_uses_selected_job_template_and_stages_beside_destination(
    tmp_path, monkeypatch
):
    repo = next(
        parent
        for parent in Path(__file__).resolve().parents
        if (parent / ".git").exists()
    )
    source = tmp_path / "source"
    clone(repo, source, "8a1edbf9e043abbe1315f1f2d3c569217148f1e5")
    selection = source / "release" / "selection.json"
    selected = json.loads(selection.read_bytes())
    selected["runtimeTemplates"] = dict(
        deployment="control-plane",
        namespaceEnv="PERFENG_KUBERNETES_NAMESPACE",
        volume="registry",
        pathPrefix="jobs/checkout.json",
    )
    selection.write_text(json.dumps(selected))
    revision = snapshot(source)
    destination = tmp_path / "volume" / "release"
    destination.parent.mkdir()
    rename = Path.rename

    def on_destination_volume(staged, target):
        if target == destination:
            assert staged.is_relative_to(destination.parent)
            assert not destination.exists()
        return rename(staged, target)

    monkeypatch.setattr(Path, "rename", on_destination_volume)
    digest = publish(
        source, revision, Path(os.environ["PERFENG_SOURCES"]), destination, os.environ
    )
    handoff = verify(destination, digest)
    (uploader,) = [
        row
        for row in handoff["requirements"]
        if row["name"] == "perfeng-s3-uploader-auth"
    ]
    assert (uploader["namespace"], uploader["keys"], uploader["deadline"]) == (
        "perf-generators",
        ["access-key", "secret-key"],
        "run",
    )
    assert {(c["kind"], c["name"], c["namespace"]) for c in uploader["consumers"]} == {
        ("Job", "registry-checkout-", "perf-generators")
    }
