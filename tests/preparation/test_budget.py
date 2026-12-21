"""Count actual operator calls separately from Infrastructure claim enrollment."""

import json
import pytest
from activation.stage import checkout as checkout
from handoff.cli import main as preview
from installer.budget import Trace
from .release import STEPS, selection
from .wire import Wire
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
