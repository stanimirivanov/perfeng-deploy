"""The installed migration preview must never dispatch a prerequisite or a migration."""

import json
from hashlib import sha256
import pytest
from handoff.installer import main, Route
from handoff.cli import main as preview
from preparation.release import selection, STEPS
from preparation.wire import Wire


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [selection], indirect=True)
def test_installed_checkpoint(checkout, monkeypatch, capsys):
    w = Wire(checkout, monkeypatch)
    session = str(w.session)
    args = ["preview-migration", session]
    assert Route.parse(args).effect == "read"
    assert main(["preflight", session, "--stage", "preparation"]) == 1
    w.supply(json.loads(capsys.readouterr().out)["rows"])
    complete_prerequisites(w, session, args, capsys)

    assert main(args) == 1
    assert not capsys.readouterr().out
    rows = [
        dict(version=f"{i:04}_fixture.sql", sha256=sha256(str(i).encode()).hexdigest())
        for i in range(1, 31)
    ]
    w.ledger(rows)
    assert main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert (
        report["ledger-digest"]
        == "sha256:"
        + sha256(
            (json.dumps(rows, sort_keys=True, indent=2) + "\n").encode()
        ).hexdigest()
    )
    assert (
        report["requestDigest"]
        == "sha256:" + sha256(report["requestBody"].encode()).hexdigest()
    )
    assert report["descriptor"] == w.digest
    assert set(report) - {"requestBody", "admission"} == {
        "descriptor",
        "target-uid",
        "stage",
        "member-digest",
        "attempt",
        "approval-policy",
        "ledger-digest",
        "destination-enrollment-digest",
        "job",
        "namespace",
        "requestDigest",
    }
    assert main(["observe-migration", session]) == 1
    assert not capsys.readouterr().out
    w.bad = "owner"
    assert main(args) == 1
    assert "ownership" in capsys.readouterr().err
    w.bad = ""
    w.ledger(rows, foreign=True)
    assert main(args) == 1
    assert not capsys.readouterr().out
    assert len(w.posts) == len(w.patches) == 2


def complete_prerequisites(w, session, args, capsys):
    for step in STEPS:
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
        w.authorize(step, json.loads(capsys.readouterr().out))
        assert main(args) == 1
        assert not capsys.readouterr().out
        assert len(w.posts) == STEPS.index(step)
        assert main([step, session]) == 1
        assert "unacknowledged" in capsys.readouterr().err
        w.witness(step)
