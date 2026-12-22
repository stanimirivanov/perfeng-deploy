"""Count actual operator calls separately from Infrastructure claim enrollment."""

import json
import os
from pathlib import Path
import subprocess
import pytest
from activation.stage import checkout as checkout
from handoff.cli import main as preview
from installer.budget import Trace
from .release import STEPS, selection
from .wire import WRITERS, Wire
from .restart import fresh

pytestmark = pytest.mark.integration


def enroll(w, step, capsys):
    assert (
        preview(
            [
                step,
                str(w.session / "anonymous"),
                w.digest,
                "--checkout-enrollment",
                str(w.enrollment),
                "--registration",
                str(w.session / "workloads/registration.json"),
                "--attempt",
                w.grant[step]["attempt"],
                "--evidence",
                str(w.session / "evidence"),
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert len(w.patches) == len(w.posts) == STEPS.index(step)
    w.authorize(step, report)
    return report


@pytest.mark.parametrize("checkout", [selection], indirect=True)
def test_prompt(checkout, monkeypatch, capsys, record_property):
    w = Wire(checkout, monkeypatch)
    w.response = "prompt"
    trace = Trace(w.session, "preparation", capsys)
    w.supply(trace.call("stage-inputs", 1)["rows"])
    for step in STEPS:
        report = enroll(w, step, capsys)
        result = trace.call(step)
        if result["status"] != "verified":
            result = trace.call(step)
        assert result["status"] == "verified"
        assert (
            result["observedUid"]
            == w.jobs[report["job"]["metadata"]["name"]]["metadata"]["uid"]
        )
        assert (
            w.posts[-1]
            == (json.dumps(report["job"], sort_keys=True, indent=2) + "\n").encode()
        )
    assert len(w.patches) == len(w.posts) == len(w.jobs) == 2
    assert w.verifications == [
        "perfeng-checkout-439-" + step for step in (STEPS[0], *STEPS)
    ]
    record_property("claim_seals", len(w.patches))
    record_property("job_posts", len(w.posts))
    record_property("verifications", len(w.verifications))
    record_property("owner_previews", len(w.claims))
    trace.finish(record_property)


@pytest.mark.parametrize("checkout", [selection], indirect=True)
def test_missing_witness(checkout, monkeypatch, capsys):
    w = Wire(checkout, monkeypatch)
    w.response = "withheld"
    trace = Trace(w.session, "preparation", capsys)
    w.supply(trace.call("stage-inputs", 1)["rows"])
    first, second = STEPS
    enroll(w, first, capsys)
    assert "[job-audit]" in trace.call(first, 1)
    enroll(w, second, capsys)
    assert "[job-audit]" in trace.call(second, 1)
    assert len(w.posts) == len(w.patches) == len(w.jobs) == 1
    w.witness(first)
    fresh(w, first)


@pytest.mark.parametrize("checkout", [selection], indirect=True)
def test_missing_readiness(checkout, monkeypatch, capsys):
    w = Wire(checkout, monkeypatch)
    trace = Trace(w.session, "preparation", capsys)
    w.supply(trace.call("stage-inputs", 1)["rows"])
    enroll(w, STEPS[0], capsys)
    (w.session / "foundations/readiness.json").unlink(missing_ok=True)
    assert "readiness" in trace.call(STEPS[0], 1)
    assert not w.patches and not w.posts


@pytest.mark.parametrize("checkout", [selection], indirect=True)
def test_original_sync_proof(checkout, monkeypatch, capsys):
    w = Wire(checkout, monkeypatch)
    trace = Trace(w.session, "preparation", capsys)
    w.supply(trace.call("stage-inputs", 1)["rows"])
    enroll(w, STEPS[0], capsys)

    def held():
        assert "original foundation sync" in trace.call(STEPS[0], 1)
        assert not w.patches and not w.posts

    path = w.session / "enrollment/foundations.json"
    original = path.read_bytes()
    grant = json.loads(original)
    attempts = grant.pop("syncAttempts")
    path.write_text(json.dumps(grant))
    held()
    grant["syncAttempts"] = dict.fromkeys(attempts, next(iter(attempts.values())))
    path.write_text(json.dumps(grant))
    held()
    path.write_bytes(original)
    name = next(iter(attempts))
    marker = w.session / "foundations" / (name + ".attempt")
    check_marker(marker, held)
    status = w.apps[name]["status"]
    check_controller_proof(status, held)
    later = "2026-12-21T11:05:00Z"
    status["history"][0]["deployStartedAt"] = later
    status["operationState"]["startedAt"] = later
    assert "readiness" in trace.call(STEPS[0], 1)
    assert not w.patches and not w.posts


def check_controller_proof(status, held):
    entry = status["history"][0]
    state = status["operationState"]
    operation = state["operation"]
    for obj, field, invalid in (
        (status, "history", []),
        (status, "history", [entry, entry]),
        (entry, "id", False),
        (entry, "deployStartedAt", "different"),
        (state, "startedAt", "invalid"),
        (operation, "info", []),
        (operation, "info", operation["info"] * 2),
    ):
        original = obj[field]
        obj[field] = invalid
        held()
        obj[field] = original


def check_marker(marker, held):
    raw = marker.read_bytes()
    marker.unlink()
    held()
    for data in (b"{", b"[]", raw + b" "):
        marker.write_bytes(data)
        held()
    marker.write_bytes(raw)


@pytest.mark.parametrize("checkout", [selection], indirect=True)
@pytest.mark.parametrize(
    "fault", ["missing", "unknown", "mis_scoped", "destination", "claim"]
)
def test_denied_writer(checkout, monkeypatch, capsys, record_property, fault):
    w = Wire(checkout, monkeypatch)
    w.response = "prompt"
    trace = Trace(w.session, "preparation", capsys)
    w.supply(trace.call("stage-inputs", 1)["rows"])
    step = STEPS[0]
    approved = enroll(w, step, capsys)
    claim = w.claims[step + "-dispatch"]

    def intercept(cmd, **kwargs):
        if cmd[0] == "curl" and "--data-binary" in cmd:
            assert json.loads(kwargs["input"]) == approved["job"]
            assert claim["immutable"]
            cmd = disrupt(cmd, fault, claim)
        return w.run(cmd, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "run", intercept)
        assert "unacknowledged" in trace.call(step, 1)
    expected = "[checkout-access]" if fault == "claim" else "[job-invalid]"
    assert expected in trace.call(step, 1)
    assert w.patches == [step + "-dispatch"] and claim["immutable"]
    assert len(w.posts) == w.denied == 1
    assert not w.jobs and not w.audit and not w.verifications
    assert not (w.session / "evidence" / f"{step}.audit.jwt").exists()
    record_property("denied", w.denied)
    record_property("seals", len(w.patches))
    record_property("posts", len(w.posts))
    record_property("jobs", len(w.jobs))
    record_property("witnesses", len(w.audit))
    record_property("verifications", len(w.verifications))
    record_property("revision", os.environ.get("GITHUB_SHA", "local"))


def disrupt(cmd, fault, claim):
    cmd = cmd.copy()
    index = cmd.index("--header")
    if fault == "missing":
        del cmd[index : index + 2]
    elif fault == "destination":
        cmd[-1] = cmd[-1].replace("perf-platform", "another")
    elif fault == "claim":
        claim["metadata"]["uid"] = "replacement"
    else:
        token = "unknown" if fault == "unknown" else WRITERS[STEPS[1]].token
        Path(cmd[index + 1][1:]).write_text(f"Authorization: Bearer {token}\n")
    return cmd
