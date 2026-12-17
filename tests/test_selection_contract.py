"""Validate the immutable selection before rendering or publishing anything."""

import json
import os
import subprocess
from types import SimpleNamespace
import pytest
from handoff import Refused, publish
from handoff.errors import Code
from handoff.rendering import render_release

REV = "a" * 40
ENV = "https://github.com/stanimirivanov/perfeng-environment.git"
APP = "perfeng-checkout-439-root"
GRAPH = "gitops/environments/checkout-439"


def selection():
    return dict(
        graphRevision=REV,
        seaweedfsImage="chrislusf/seaweedfs:4.58@sha256:f26673b1a6c7545d8b68f70513ebe07b71d2c5d1173357039e5b679bcb5ea168",
        target={"kubeVersion": "1.35.0"},
        stages=["root"],
        foundationApplications=[],
        runtimeTemplates={},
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
        assert argv[0] == "git"
        assert argv[1] == "-C"
        cmd = argv[3:]
        if cmd[:2] == ["cat-file", "-t"] and cmd[2] == REV:
            return SimpleNamespace(
                stdout=response.get("object_type", "commit").encode()
            )
        if cmd == ["remote", "get-url", "origin"]:
            return SimpleNamespace(stdout=response.get("origin", ENV).encode())
        if cmd == ["archive", "--format=tar", f"{REV}:{GRAPH}"]:
            return SimpleNamespace(stdout=response["archive"])
        for filename, doc in [("selection", selected), ("delivery", delivery)]:
            if cmd == ["show", f"{REV}:release/{filename}.json"]:
                raw = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
                return SimpleNamespace(stdout=raw)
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
        ({"target": None}, {}, "expected object for target"),
        ({"stages": [0]}, {}, "expected names for stages"),
        (
            {"foundationApplications": [""]},
            {},
            "expected names for foundationApplications",
        ),
        ({"runtimeTemplates": None}, {}, "expected object for runtimeTemplates"),
        (
            {},
            {"other": True},
            "unsupported delivery policy; review its render semantics",
        ),
        ({}, {"inputs": [None]}, "expected objects for inputs"),
        *[
            (
                {"graphRevision": value},
                {"inputs": []},
                "installer root must select a full immutable revision",
            )
            for value in (False, "HEAD")
        ],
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
    "field,code,reason",
    [
        (
            "graphRevision",
            Code.SOURCE,
            "installer root must select a full immutable revision",
        ),
        ("target", Code.INPUT, "expected object for target"),
        ("stages", Code.INPUT, "expected names for stages"),
        (
            "foundationApplications",
            Code.INPUT,
            "expected names for foundationApplications",
        ),
        ("runtimeTemplates", Code.INPUT, "expected object for runtimeTemplates"),
    ],
)
def test_missing_selection_field_does_not_publish(
    tmp_path, monkeypatch, field, code, reason
):
    selected = selection()
    del selected[field]
    setup_git(monkeypatch, tmp_path, selected, {"inputs": []})

    with pytest.raises(Refused, match=reason) as refused:
        publish(tmp_path, REV, tmp_path, tmp_path / "release", {})

    assert refused.value.code is code
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "raw,code",
    [
        (b'{"target":{"kubeVersion":"1","kubeVersion":"2"}}', Code.JSON_DUPLICATE),
        (b'{"target":{"kubeVersion":NaN}}', Code.JSON_NUMBER),
        (b'{"target":{"kubeVersion":1e1000}}', Code.JSON_NUMBER),
    ],
)
def test_publication_refuses_ambiguous_selection_json(tmp_path, monkeypatch, raw, code):
    setup_git(monkeypatch, tmp_path, raw, {"inputs": []})

    with pytest.raises(Refused) as refused:
        publish(tmp_path, REV, tmp_path, tmp_path / "release", {})

    assert refused.value.code is code
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "revision,options,reason",
    [
        ("HEAD", {}, "select a full immutable Git commit"),
        (REV, {"object_type": "tag"}, "selected Git object must be a commit"),
        (
            REV,
            {"origin": "elsewhere"},
            f"Application {APP} revision {REV} source {GRAPH}: perfeng-environment checkout has an unexpected origin",
        ),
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


def test_unrenderable_git_source_identifies_selected_application(monkeypatch, tmp_path):
    setup_git(
        monkeypatch, tmp_path, selection(), {"inputs": []}, archive=b"invalid archive"
    )
    with pytest.raises(Refused) as refused:
        render_release(tmp_path, REV, tmp_path, {})
    assert str(refused.value) == (
        f"Application {APP} revision {REV} source {GRAPH}: "
        "cannot extract pinned chart or overlay; verify the source path"
    )
