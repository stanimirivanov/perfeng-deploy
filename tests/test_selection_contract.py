"""Validate the immutable selection before rendering or publishing anything."""

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
import pytest
from handoff import Refused, publish
from handoff.rendering import render_release

REV = "a" * 40
NATIVE = "cd4f3927e0a19895d8e1149321bf557e7d13c533"
ENV = "https://github.com/stanimirivanov/perfeng-environment.git"
ROOT = {"spec": {"source": {"targetRevision": REV}}}


def selection():
    return dict(
        root=ROOT,
        target={"kubeVersion": "1.35.0"},
        stages=["root"],
        foundationApplications=[],
        namedPreparation=NATIVE,
    )


def setup_git(monkeypatch, tmp_path, selected, delivery, **response):
    def run(argv, *, cwd, env, **options):
        assert options == {
            "input": None,
            "capture_output": True,
            "check": True,
            "timeout": 90,
        }
        assert env["PATH"] == os.defpath
        if argv[0] == "git" and argv[1] == "clone":
            assert argv[2:6] == [
                "--quiet",
                "--local",
                "--no-hardlinks",
                "--no-checkout",
            ]
            assert Path(argv[-2]) == tmp_path / "perfeng-environment"
            Path(argv[-1]).mkdir()
            return SimpleNamespace(stdout=b"")
        if argv[0] != "git":
            assert cwd.is_dir()
            assert argv[1:] == [
                "scripts/gitops.py",
                "render-checkout-root",
                "--named-checkout",
                "--revision",
                NATIVE,
            ]
            return SimpleNamespace(
                stdout=json.dumps(response.get("canonical", ROOT)).encode()
            )
        assert argv[1] == "-C"
        cmd = argv[3:]
        if cmd[:2] == ["cat-file", "-t"] and cmd[2] in {NATIVE, REV}:
            return SimpleNamespace(
                stdout=response.get("object_type", "commit").encode()
            )
        if cmd == ["remote", "get-url", "origin"]:
            return SimpleNamespace(stdout=response.get("origin", ENV).encode())
        if cmd in (
            ["remote", "set-url", "origin", ENV],
            ["checkout", "--quiet", "--detach", NATIVE],
        ):
            return SimpleNamespace(stdout=b"")
        if cmd == ["archive", "--format=tar", f"{REV}:app"]:
            return SimpleNamespace(stdout=response["archive"])
        for filename, doc in [("selection", selected), ("delivery", delivery)]:
            if cmd == ["show", f"{REV}:release/{filename}.json"]:
                return SimpleNamespace(stdout=json.dumps(doc).encode())
        pytest.fail(f"unexpected Git request {cmd}")

    monkeypatch.setattr(subprocess, "run", run)


@pytest.mark.parametrize(
    "changes,delivery,reason",
    [
        (
            {"unknown": True},
            {"inputs": []},
            "unsupported selection; review its render semantics",
        ),
        ({"root": []}, {}, "expected object for root"),
        ({"target": None}, {}, "expected object for target"),
        ({"stages": [0]}, {}, "expected names for stages"),
        (
            {"foundationApplications": [""]},
            {},
            "expected names for foundationApplications",
        ),
        ({"namedPreparation": None}, {}, "expected a value for native revision"),
        (
            {},
            {"other": True},
            "unsupported delivery policy; review its render semantics",
        ),
        ({}, {"inputs": [None]}, "expected objects for inputs"),
        (
            {"namedPreparation": REV},
            {"inputs": []},
            "review the native preparation renderer before selecting a new revision",
        ),
        (
            {"root": {"spec": []}},
            {"inputs": []},
            "expected object for installer root spec",
        ),
        (
            {"root": {"spec": {"source": []}}},
            {"inputs": []},
            "expected object for installer root source",
        ),
        *[
            (
                {"root": {"spec": {"source": {"targetRevision": value}}}},
                {"inputs": []},
                "installer root must select a full immutable revision",
            )
            for value in [False, "HEAD"]
        ],
        (
            {"root": {"metadata": {}, **ROOT}},
            {"inputs": []},
            "installer root differs from its reviewed manual Application",
        ),
    ],
)
def test_selection_refusal_precedes_publication(
    tmp_path, monkeypatch, changes, delivery, reason
):
    setup_git(monkeypatch, tmp_path, {**selection(), **changes}, delivery)
    out = tmp_path / "release"
    with pytest.raises(Refused) as refused:
        publish(tmp_path, REV, tmp_path, out, {})
    assert str(refused.value) == reason
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "revision,options,reason",
    [
        ("HEAD", {}, "select a full immutable Git commit"),
        (REV, {"object_type": "tag"}, "selected Git object must be a commit"),
        (
            REV,
            {"origin": "elsewhere"},
            "perfeng-environment checkout has an unexpected origin",
        ),
        (REV, {"canonical": []}, "expected object for installer root"),
    ],
)
def test_checked_local_sources_only(tmp_path, monkeypatch, revision, options, reason):
    setup_git(monkeypatch, tmp_path, selection(), {"inputs": []}, **options)
    with pytest.raises(Refused) as refused:
        render_release(tmp_path, revision, tmp_path, {})
    assert str(refused.value) == reason


@pytest.mark.parametrize(
    "error", [FileNotFoundError("test"), subprocess.TimeoutExpired("git", 90)]
)
def test_render_tool_failure_names_the_tool_without_disclosing_output(
    tmp_path, monkeypatch, error
):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(Refused) as refused:
        render_release(tmp_path, REV, tmp_path, {})
    assert str(refused.value) == "git failed; verify the pinned input and render tool"


def test_republish_rejects_an_existing_destination_before_any_tool(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        subprocess, "run", lambda *_a, **_kw: pytest.fail("unexpected tool")
    )
    with pytest.raises(Refused) as refused:
        publish(tmp_path, REV, tmp_path, tmp_path, {})
    assert (
        str(refused.value)
        == "choose a new output directory; existing publications are retained"
    )


@pytest.mark.parametrize(
    "changes,archive,reason",
    [
        ({"repoURL": ""}, b"", "expected a value for repository URL"),
        (
            {"repoURL": "https://github.com/example/other.git"},
            b"",
            "unsupported Git repository; use a reviewed source checkout",
        ),
        ({"path": False}, b"", "expected a value for source path"),
        (
            {},
            b"invalid archive",
            "cannot extract pinned chart or overlay; verify the source path",
        ),
    ],
)
def test_unrenderable_git_source_identifies_selected_application(
    monkeypatch, tmp_path, changes, archive, reason
):
    source = {"repoURL": ENV, "targetRevision": REV, "path": "app", **changes}
    root = {
        "metadata": {"name": "root"},
        "spec": {
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": "work",
            },
            "source": source,
        },
    }
    setup_git(
        monkeypatch,
        tmp_path,
        {**selection(), "root": root},
        {"inputs": []},
        canonical=root,
        archive=archive,
    )
    with pytest.raises(Refused) as refused:
        render_release(tmp_path, REV, tmp_path, {})
    assert (
        str(refused.value)
        == f"Application root revision {REV} source {source['path']}: {reason}"
    )
