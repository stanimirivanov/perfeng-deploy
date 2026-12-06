"""Verify the public publication API against the pinned source histories."""

import os
import subprocess
from pathlib import Path
import pytest
from handoff import publish, verify, compare, Refused
from handoff.cli import main
from handoff.errors import Code

pytestmark = [pytest.mark.integration, pytest.mark.mutation]
ROOT = Path(__file__).resolve().parents[1]


def test_isolated_tools_and_reproducible_verification(tmp_path, monkeypatch, capfd):
    revision = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    run = subprocess.run
    children = set()

    def inspected(args, **kwargs):
        env = kwargs["env"]
        assert "GH_TOKEN" not in env and "EXTRA_CANARY" not in env
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        children.add(Path(args[0]).name)
        return run(args, **kwargs)

    monkeypatch.setattr(subprocess, "run", inspected)
    out = tmp_path / "publication"
    digest = publish(
        ROOT,
        revision,
        Path(os.environ["PERFENG_SOURCES"]),
        out,
        {"PATH": os.environ["PATH"], "GH_TOKEN": "canary", "EXTRA_CANARY": "canary"},
    )
    assert {"git", "helm", "kubectl"} <= children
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
        publish(ROOT, revision, tmp_path, out, {})
