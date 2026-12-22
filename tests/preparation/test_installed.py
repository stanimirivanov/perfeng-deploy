"""Both preparation steps require enrolled evidence before any effect."""

import json
import os

import pytest

from activation.stage import checkout as checkout
from handoff.cli import main as preview
from handoff.installer import main, Route
from .custody import check_custody, creations
from .release import selection, STEPS
from .wire import Wire
from .job_cases import SETTLED
from .restart import fresh, refuse_unsettled


@pytest.mark.parametrize("step", ["database-roles", "keycloak-database"])
def test_missing_enrollment(tmp_path, step, capsys):
    tmp_path.chmod(0o700)
    args = [step, str(tmp_path)]
    assert Route.parse(args).effect == "target-write"
    assert main(args) == 1
    assert "private session" in capsys.readouterr().err


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [selection], indirect=True)
@pytest.mark.parametrize("step", STEPS)
def test_resume(checkout, step, monkeypatch, capsys, record_property):
    w = Wire(checkout, monkeypatch)
    session = str(w.session)
    assert main(["preflight", session, "--stage", "preparation"]) == 1
    w.supply(json.loads(capsys.readouterr().out)["rows"])
    for bad in ("ready", "database"):
        w.bad = bad
        assert main([step, session]) == 1
        assert not capsys.readouterr().out
    w.bad = ""
    for current in STEPS:
        assert (
            preview(
                [
                    current,
                    str(w.session / "anonymous"),
                    w.digest,
                    "--checkout-enrollment",
                    str(w.enrollment),
                    "--registration",
                    str(w.session / "workloads/registration.json"),
                    "--attempt",
                    w.grant[current]["attempt"],
                    "--evidence",
                    str(w.session / "evidence"),
                ]
            )
            == 0
        )
        reviewed = json.loads(capsys.readouterr().out)
        w.authorize(current, reviewed)
        args = [current, session]
        blocked(w, current, args, capsys)
        dispatch(w, args, reviewed, monkeypatch, capsys)
        assert main(args) == 1
        check_hold(capsys, "job-audit", "Infrastructure", "audit witness")
        fresh(w, current, refusal="job-audit", reason="Infrastructure")
        w.witness(current)
        assert main(args) == 0
        assert json.loads(capsys.readouterr().out)["status"] == "verified"
        if current == step:
            exercise_faults(w, current, capsys)
            record_delivery(w, step, record_property)
            w.jobs["perfeng-checkout-439-" + step]["status"].update(SETTLED)
            fresh(w, step)
            break
    record_property("adapter", step)
    record_property("revision", os.environ.get("GITHUB_SHA", "local"))


def dispatch(w, args, reviewed, monkeypatch, capsys):
    check_interruption(w, args, monkeypatch, capsys)
    check_refusals(w, args, monkeypatch, capsys)
    with creations(monkeypatch) as files:
        assert main(args) == 1
    check_custody(files, w.session)
    assert any(p.name == "authorization" for p in files)
    capture = capsys.readouterr()
    assert "unacknowledged" in capture.err and not capture.out
    assert "test-token" not in capture.err and "Bearer" not in capture.err
    assert (
        w.posts[-1]
        == (json.dumps(reviewed["job"], sort_keys=True, indent=2) + "\n").encode()
    )


def check_interruption(w, args, monkeypatch, capsys):
    def interrupt(_name):
        raise KeyboardInterrupt

    before = len(w.patches), len(w.posts)
    with monkeypatch.context() as patch, creations(monkeypatch) as files:
        patch.setattr(w.api, "after_read", interrupt)
        with pytest.raises(KeyboardInterrupt):
            main(args)
    check_custody(files, w.session)
    assert capsys.readouterr() == ("", "")
    assert (len(w.patches), len(w.posts)) == before


def check_refusals(w, args, monkeypatch, capsys):
    writer = w.session / "preparation" / (args[0] + ".kubeconfig")
    reader = w.session / "workloads/kubeconfig"
    before = len(w.patches), len(w.posts)
    for path, field in (
        (reader, "as"),
        (reader, "tokenFile"),
        (writer, "exec"),
        (writer, "auth-provider"),
        (writer, "server"),
        (writer, "certificate-authority-data"),
    ):
        original = path.read_bytes()
        config = json.loads(original)
        if field in {"server", "certificate-authority-data"}:
            config["clusters"][0]["cluster"][field] = "private-canary"
        else:
            config["users"][0]["user"][field] = "private-canary"
        path.write_text(json.dumps(config))
        with creations(monkeypatch) as files:
            assert main(args) == 1
        path.write_bytes(original)
        capture = capsys.readouterr()
        assert not capture.out and "[checkout-access]" in capture.err
        assert "private-canary" not in capture.err and "test-token" not in capture.err
        if path == reader:
            assert not files
        else:
            check_custody(files, w.session)
        assert (len(w.patches), len(w.posts)) == before


def record_delivery(w, step, record_property):
    expected = STEPS[: STEPS.index(step) + 1]
    assert w.patches == [name + "-dispatch" for name in expected]
    assert [json.loads(body)["metadata"]["name"] for body in w.posts] == [
        "perfeng-checkout-439-" + name for name in expected
    ]
    assert len(w.jobs) == len(expected)
    record_property("claim_seals", len(w.patches))
    record_property("job_posts", len(w.posts))
    record_property("observed_jobs", len(w.jobs))


def exercise_faults(w, step, capsys):
    args = [step, str(w.session)]
    for bad in (
        ("perfeng_runtime", "privilege")
        if step == STEPS[0]
        else ("perfeng_checkout_keycloak", "owner")
    ):
        w.bad = bad
        assert main(args) == 1
        check_hold(capsys, "database-login", "Database", "login")
    w.bad = "login-error"
    fresh(w, step, refusal="database-login", reason="Database")
    w.bad = ""
    name = "perfeng-checkout-439-" + step
    job = w.jobs.pop(name)
    assert main(args) == 1
    assert "spent claim" in capsys.readouterr().err
    w.jobs[name] = job
    uid = job["metadata"]["uid"]
    job["metadata"]["uid"] = "foreign"
    assert main(args) == 1
    check_hold(capsys, "job-audit", "Infrastructure", "audit witness")
    job["metadata"]["uid"] = uid
    job["status"]["succeeded"] = 0
    assert main(args) == 1
    assert "[job-invalid]" in capsys.readouterr().err
    job["status"]["succeeded"] = 1


def blocked(w, current, args, capsys):
    if current == "keycloak-database":
        refuse_unsettled(w, "database-roles", current)
        job = w.jobs["perfeng-checkout-439-database-roles"]
        job["status"]["conditions"].append(dict(type="FailureTarget", status="True"))
        assert main(args) == 1
        assert (len(w.patches), len(w.posts), len(w.jobs)) == (1, 1, 1)
        check_hold(capsys, "job-invalid", "Infrastructure", "CREATE audit")
        job["status"]["conditions"].pop()
        w.bad = "privilege"
        assert main(args) == 1
        check_hold(capsys, "database-login", "Database", "privileges")
        assert len(w.posts) == 1
        w.bad = ""
    w.bad = "foreign"
    assert main(args) == 1
    assert "partial database state" in capsys.readouterr().err
    w.bad = ""
    refuse_worker_proof(w, args, capsys)
    claim = w.claims[current + "-dispatch"]
    original = claim["metadata"]["uid"]
    claim["metadata"]["uid"] = "foreign"
    assert main(args) == 1
    assert "dispatch claim" in capsys.readouterr().err
    claim["metadata"]["uid"] = original
    missing_input(w, args, capsys)


def refuse_worker_proof(w, args, capsys):
    pull = w.enrollment / "cold-worker.jwt"
    token = pull.read_bytes()
    pull.unlink()
    assert main(args) == 1
    assert (
        "Infrastructure: restore the independent cold-worker" in capsys.readouterr().err
    )
    pull.write_bytes(b"invalid")
    assert main(args) == 1
    assert not capsys.readouterr().out
    pull.write_bytes(token)


def missing_input(w, args, capsys):
    bootstrap = w.api.objects.pop("perfeng-s3-auth")
    assert main(args) == 1
    assert "preparation stage inputs blocked" in capsys.readouterr().err
    w.api.objects["perfeng-s3-auth"] = bootstrap
    evidence = next((w.session / "evidence").glob("*.jwt"))
    body = evidence.read_bytes()
    evidence.unlink()
    assert main(args) == 1
    assert not capsys.readouterr().out
    evidence.write_bytes(body)


def check_hold(capsys, code, owner, remedy):
    error = capsys.readouterr()
    assert not error.out
    assert f"[{code}]" in error.err and owner in error.err
    assert remedy in error.err and "Do not resubmit" in error.err
    assert "claim" in error.err and "pull grant" not in error.err
