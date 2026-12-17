"""Exercise the disposable CI command through its public interface."""

import json
import fcntl
import multiprocessing
import pytest
from qualification.e3 import run
from stage_lab import REPORTING, resume_in_child


def test_missing_reporting_secret_holds(lab):
    del lab.objects[REPORTING]
    assert lab.report("workloads")["eligible"]
    assert not lab.report("run")["eligible"]
    lab.stages.clear()
    status = run([*lab.args, "--start"])
    assert lab.posts == []
    assert status == 1
    assert lab.stages == ["run"]


@pytest.mark.parametrize(
    "change", ["resume", "expired", "principal", "different-request", "bad-id"]
)
def test_submit_run_recovers_original_acceptance(lab, capsys, change):
    lab.change = change
    assert run([*lab.args, "--start", "--drop-ack"]) == 1
    assert not (lab.root / "ci-run/accepted.json").exists()
    if change == "expired":
        path = lab.root / "ci-run/intent.json"
        path.write_text(json.dumps({**json.loads(path.read_bytes()), "created": 0}))
    if change == "principal":
        lab.identity["sub"] = "other"
    assert run([*lab.args, "--resume"]) == int(change != "resume")
    if change == "resume":
        lab.reporting.unlink()
        assert run([*lab.args, "--resume"]) == 0
        assert capsys.readouterr().out.splitlines() == [lab.rid, lab.rid]
        assert lab.exchanges == 2 and lab.stages == ["run", "run"]
    assert len(lab.posts) == (1 if change in ("expired", "principal") else 2)
    assert len(set(lab.posts)) == len(lab.effects) == 1


@pytest.mark.parametrize(
    "mismatch",
    [
        ("uid", "target UID differs"),
        ("actor", "restore the scoped stage observer"),
        ("endpoint", "Infrastructure connection differs"),
        ("ca", "Infrastructure connection differs"),
    ],
)
@pytest.mark.parametrize("resume", [False, True])
def test_separate_target_mismatch_sends_zero_run_submissions(
    lab, capsys, mismatch, resume
):
    if resume:
        assert run([*lab.args, "--start", "--drop-ack"]) == 1
    lab.change, diagnostic = mismatch
    assert run([*lab.args, "--resume" if resume else "--start"]) == 1
    assert diagnostic in capsys.readouterr().err
    assert len(lab.posts) == lab.exchanges == int(resume)
    assert (lab.root / "ci-run/intent.json").exists() == resume
    assert not (lab.root / "ci-run/accepted.json").exists()


@pytest.mark.parametrize(
    "field", ["issuer", "api", "targetUid", "caSha256", "ca-file", "absent"]
)
@pytest.mark.parametrize("resume", [False, True])
def test_gateway_mismatch_prevents_exchange(lab, field, resume):
    if resume:
        assert run([*lab.args, "--start", "--drop-ack"]) == 1
    if field == "ca-file":
        (lab.root / "ca").write_bytes(b"unrelated")
    elif field == "absent":
        lab.gateway.unlink()
    else:
        lab.gateway.write_text(
            json.dumps({**json.loads(lab.gateway.read_bytes()), field: "foreign"})
        )
    assert run([*lab.args, "--resume" if resume else "--start"]) == 1
    assert len(lab.posts) == lab.exchanges == int(resume)


@pytest.mark.parametrize(
    "change",
    ["uid", "resourceVersion", "missing", "expired", "descriptor", "target", "earlier"],
)
def test_current_owner_scope_required(lab, change, capsys):
    if change in ("uid", "resourceVersion"):
        lab.objects[REPORTING][change] = "changed"
    elif change == "missing":
        lab.reporting.unlink()
    elif change == "expired":
        lab.sign("run", expired=True)
    elif change == "descriptor":
        (lab.root / "anonymous/receipt.json").write_text(
            '{"descriptor":"release@sha256:other"}'
        )
    elif change == "target":
        lab.sign("run", foreign_target=True)
    else:
        lab.objects["runtime"]["resourceVersion"] = "9"
    assert run([*lab.args, "--start"]) == 1
    assert "stage evidence incomplete or stale" in capsys.readouterr().err
    assert lab.posts == []


@pytest.mark.parametrize("resume", [False, True])
def test_evidence_changes_while_waiting_for_lock(lab, monkeypatch, resume):
    if resume:
        assert run([*lab.args, "--start", "--drop-ack"]) == 1
    assert lab.report("run")["eligible"]
    lab.stages.clear()
    lock = fcntl.flock

    def wait(fd, flags):
        assert flags == fcntl.LOCK_EX
        lab.reporting.unlink()
        lock(fd, flags)

    monkeypatch.setattr(fcntl, "flock", wait)
    assert run([*lab.args, "--resume" if resume else "--start"]) == 1
    assert lab.stages == ["run"] and len(lab.posts) == int(resume)


def test_lost_or_ambiguous_intent_never_restarts(lab):
    assert run([*lab.args, "--resume"]) == 1
    assert run([*lab.args, "--start", "--drop-ack"]) == 1
    intent = lab.root / "ci-run/intent.json"
    assert run([*lab.args, "--start"]) == 1
    intent.write_text(json.dumps({**json.loads(intent.read_bytes()), "key": ""}))
    assert run([*lab.args, "--resume"]) == 1
    intent.unlink()
    for mode in ("--start", "--resume"):
        assert run([*lab.args, mode]) == 1
    assert len(lab.posts) == len(lab.effects) == 1


@pytest.mark.integration
def test_fresh_interpreter_replays_same_bytes_and_key(lab):
    lab.change = "lost-response"
    assert run([*lab.args, "--start"]) == 1
    lab.owner = None
    ctx = multiprocessing.get_context("spawn")
    reader, writer = ctx.Pipe(duplex=False)
    process = ctx.Process(target=resume_in_child, args=(lab, writer))
    process.start()
    process.join(20)
    if process.is_alive():
        process.kill()
        process.join()
    assert process.exitcode == 0
    status, output, posts, effects = reader.recv()
    assert (status, output.strip()) == (0, lab.rid)
    assert posts == lab.posts * 2 and len(posts) == 2
    assert effects == lab.effects and len(effects) == 1


@pytest.mark.parametrize("change", ["descriptor", "targetUid", "stage", "eligible"])
def test_substituted_stage_verdict_holds(lab, change):
    lab.change = change
    assert run([*lab.args, "--start"]) == 1
    assert lab.posts == []


def test_receipt_must_match_original_intent(lab):
    assert run([*lab.args, "--start"]) == 0
    receipt = lab.root / "ci-run/accepted.json"
    receipt.write_text(json.dumps({"intent": "other", "runId": lab.rid}))
    assert run([*lab.args, "--resume"]) == 1
    assert len(lab.posts) == lab.exchanges == 1


def test_changed_binding_cannot_replay(lab):
    assert run([*lab.args, "--start", "--drop-ack"]) == 1
    lab.key.write_bytes(b"replacement")
    assert run([*lab.args, "--resume"]) == 1
    assert len(lab.posts) == lab.exchanges == 1


def test_scoped_observer_only(lab, monkeypatch):
    import subprocess

    original = subprocess.run

    def scoped(cmd, **kwargs):
        if cmd[0] == "kubectl":
            assert str(lab.root / "infra") not in [str(item) for item in cmd]
        return original(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "run", scoped)
    assert run([*lab.args, "--start"]) == 0
    assert len(lab.posts) == 1


def test_concurrent_starts(lab):
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: run([*lab.args, "--start"]), range(2)))
    assert sorted(results) == [0, 1]
    assert len(lab.posts) == len(lab.effects) == lab.exchanges == 1
