"""Reopen a real installer session in a new interpreter with recorded services."""

import json
from pathlib import Path
import subprocess

from activation.session import save
from activation.stage import Destination, recording_processes
from inputs.observer import UID
from .job_cases import FAULTS
from .wire import DB, Wire


def refuse_unsettled(wire, step, consumer):
    job = wire.jobs["perfeng-checkout-439-" + step]
    original = job["status"]
    for fault in FAULTS:
        job["status"] = dict(original, **fault.change)
        if consumer == "observe-migration":
            fresh(
                wire,
                consumer,
                refusal="migration-hold",
                reason=fault.observation_reason,
            )
        else:
            fresh(wire, consumer, refusal=fault.preparation_code, reason=step)
    job["status"] = original


def fresh(wire, step, *, refusal=None, reason=""):
    """Start an independent interpreter with only the session and external API state."""
    import os
    import sys
    from importlib import resources

    directory = wire.session.parent / "independent"
    directory.mkdir(exist_ok=True)
    save(
        directory / "observed.json",
        dict(
            bad=wire.bad,
            jobs=wire.jobs,
            claims=wire.claims,
            guards=list(wire.guards.values()),
            objects=wire.api.objects,
            versions=wire.api.versions,
        ),
    )
    paths = [
        str(Path(str(resources.files("handoff"))).resolve().parent),
        str(Path(__file__).resolve().parents[1]),
    ]
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from preparation.restart import resume_fixture; raise SystemExit(resume_fixture())",
            str(wire.session),
            step,
        ],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(paths)},
        cwd=directory,
        capture_output=True,
        timeout=45,
    )
    if refusal:
        assert result.returncode == 1 and not result.stdout, result
        error = result.stderr.decode()
        assert f"[{refusal}]" in error and reason in error, (step, error)
        assert "Do not resubmit" in error and "claim" in error
        assert "private-" not in error and "pull grant" not in error
        return
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert (
        report["observedUid"]
        == wire.jobs["perfeng-checkout-439-" + step]["metadata"]["uid"]
    )
    assert report["destination"] == DB


def resume_fixture():
    from importlib import resources
    import sys
    import pytest
    from handoff.installer import main

    data = json.loads(Path("observed.json").read_bytes())
    w = Wire.__new__(Wire)
    w.session = Path(sys.argv[1])
    w.grant = json.loads((w.session / "enrollment/preparation.json").read_bytes())
    w.jobs = data["jobs"]
    w.claims = data["claims"]
    w.guards = {(g["metadata"]["name"], g["kind"]): g for g in data["guards"]}
    w.bad = data["bad"]
    w.posts = []
    w.patches = []
    w.api = Destination()
    w.api.cluster_uid = UID
    w.api.objects = data["objects"]
    w.api.versions = data["versions"]
    original = resources.files
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            resources,
            "files",
            lambda name: (
                w.session / "anonymous/packages"
                if name == "handoff.registry"
                else original(name)
            ),
        )
        recording_processes(patch, w.api)
        w.original = subprocess.run
        patch.setattr(subprocess, "run", w.run)
        status = main([sys.argv[2], sys.argv[1]])
        assert not w.posts and not w.patches
        return status
