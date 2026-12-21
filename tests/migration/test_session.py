"""Installed migration review stays read-only even with matching signed evidence."""

import json
import os
from pathlib import Path
from hashlib import sha256
import pytest
from handoff.installer import main, Route
from handoff.installer.migration import verify_observation, verify_preview
from handoff.cli import main as preview
from preparation.custody import check_custody, creations, replace_reader
from preparation.release import selection, STEPS
from preparation.wire import DB, Wire
from preparation.restart import fresh, refuse_unsettled
from preparation.job_cases import FAULTS, SETTLED
from activation.session import save
from migration_ledger_model import job_audit_observation
from migration_wire import (
    APPLIED,
    MIGRATION_XID,
    OTHER_XID,
    NAME,
    WRITER,
    job_create_event,
    session_logs,
    stored_job,
)
from .evidence import (
    recorded_mount,
    recorded_pod,
    recorded_snapshot,
    sign_database_observation,
)


def prepared_session(checkout, monkeypatch, capsys):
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
    return w, rows


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [selection], indirect=True)
def test_job_status_after_restart(checkout, monkeypatch, capsys):
    w, rows = prepared_session(checkout, monkeypatch, capsys)
    refuse_unsettled(w, "keycloak-database", "preview-migration")
    w.jobs["perfeng-checkout-439-keycloak-database"]["status"].update(SETTLED)
    assert main(["preview-migration", str(w.session)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert verify_preview(w.enrollment, report) == DB
    observation, result = sign_original(w, report, rows)
    job = w.jobs[NAME]
    original = job["status"]
    for fault in FAULTS:
        # Keep the independent observation unchanged. Each restart needs a
        # current 60-second fixture signature, including under coverage.
        sign_database_observation(observation, report, result, w.database_key)
        job["status"] = dict(original, **fault.change)
        fresh(
            w,
            "observe-migration",
            refusal="migration-hold",
            reason=fault.observation_reason,
        )
    job["status"] = original
    sign_database_observation(observation, report, result, w.database_key)
    assert main(["observe-migration", str(w.session)]) == 1
    assert (
        "migration ledger attribution is held pending Deploy review"
        in capsys.readouterr().err
    )
    assert len(w.posts) == len(w.patches) == 2


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [selection], indirect=True)
def test_installed_checkpoint(checkout, monkeypatch, capsys):
    w, rows = prepared_session(checkout, monkeypatch, capsys)
    session = str(w.session)
    args = ["preview-migration", session]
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
    assert verify_preview(w.enrollment, report) == DB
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
    observe_original(w, report, rows, capsys)
    w.bad = "owner"
    assert main(args) == 1
    assert "ownership" in capsys.readouterr().err
    w.bad = ""
    w.ledger(rows, foreign=True)
    assert main(args) == 1
    assert not capsys.readouterr().out
    assert len(w.posts) == len(w.patches) == 2


def record_job(w, report):
    for i, guard in enumerate(report["admission"]):
        guard["metadata"].update(
            uid=f"migration-guard-{i}", generation=1, resourceVersion="9"
        )
        guard["status"] = dict(observedGeneration=1, typeChecking={})
        w.guards[NAME, guard["kind"]] = guard
    save(w.enrollment / "migration-authorization.json", dict(items=report["admission"]))
    request = json.loads(report["requestBody"])
    w.jobs[NAME] = stored_job(request)
    w.jobs[NAME]["status"]["completionTime"] = "2026-01-01T00:00:05Z"
    return job_audit_observation(
        job_create_event(request, w.jobs[NAME], WRITER), report
    )


def check_unverified_job(w, args, capsys):
    original = w.jobs.pop(NAME)
    assert main(args) == 1
    absent = capsys.readouterr()
    assert not absent.out and "migration Job is absent" in absent.err
    assert "[migration-hold]" in absent.err and "Do not resubmit" in absent.err
    assert len(w.posts) == len(w.patches) == 2
    conditions = original["status"]["conditions"]
    incomplete = "no verified successful completion"
    duplicate = dict(type="Complete", status="False")
    failing = dict(type="FailureTarget", status="True")
    for change, reason in (
        (dict(succeeded=True), incomplete),
        (dict(succeeded=1.0), incomplete),
        (dict(conditions=[*conditions, duplicate]), incomplete),
        (dict(conditions=[*conditions, failing]), incomplete),
        (dict(active=1), "status.active"),
        (dict(terminating=1), "status.terminating"),
        (dict(failed=1), "status.failed"),
        (
            dict(uncountedTerminatedPods={"failed": ["failed-pod"]}),
            "status.uncountedTerminatedPods",
        ),
        (
            dict(startTime="2026-01-01T00:00:00.001Z"),
            "startTime must record whole seconds",
        ),
    ):
        w.jobs[NAME] = dict(original, status=dict(original["status"], **change))
        assert main(args) == 1
        refused = capsys.readouterr()
        assert not refused.out and reason in refused.err
        assert "[migration-hold]" in refused.err and "Do not resubmit" in refused.err
        assert len(w.posts) == len(w.patches) == 2
    w.jobs[NAME] = original


def sign_original(w, report, rows):
    uid, audit = record_job(w, report)
    login, insert = session_logs(MIGRATION_XID)
    pod = recorded_pod(uid, "controller")
    result = dict(
        pod=pod,
        mountedCa=recorded_mount(DB["tlsCaDigest"]),
        connection=dict(
            podUid=pod["uid"],
            sourceAddress=pod["ip"],
            sourcePort=login["remote_port"],
            destinationAddress=DB["serverAddress"],
            destinationPort=DB["tlsPort"],
            openedAt="2026-01-01T00:00:01Z",
            closedAt="2026-01-01T00:00:03Z",
        ),
        schemaVersion=2,
        jobUid=uid,
        audit=audit,
        destination=DB,
        before=dict(
            recorded_snapshot(DB),
            schemaOid=None,
            xmax="371",
            observedAt="2025-12-31T23:59:58Z",
        ),
        after=dict(
            recorded_snapshot(DB),
            xmax="412",
            observedAt="2026-01-01T00:00:05Z",
            transaction=dict(xid=str(MIGRATION_XID), status="committed"),
        ),
        authorized=login,
        execute=insert,
        rows=[dict(row, applied_at=APPLIED, xmin=MIGRATION_XID) for row in rows],
    )
    observation = w.session / "evidence/migration-observation.json"
    sign_database_observation(observation, report, result, w.database_key)
    return observation, result


def observe_original(w, report, rows, capsys):
    observation, result = sign_original(w, report, rows)
    pod, audit = result["pod"], result["audit"]
    login, insert = result["authorized"], result["execute"]
    args = ["observe-migration", str(w.session)]
    assert Route.parse(args).effect == "read"
    check_unverified_job(w, args, capsys)

    # All selected versions and application times match even if another
    # transaction wrote one row. Neither observation can unlock C11.
    mixed = [*result["rows"][:-1], dict(result["rows"][-1], xmin=OTHER_XID)]
    inexact = dict(result["rows"][0], applied_at="2026-01-01T00:00:02.000500001Z")
    held = "migration ledger attribution is held pending Deploy review"
    for scope, evidence, reason in (
        (dict(report, attempt="another"), result, "owner JWT scope differs"),
        (
            report,
            dict(result, rows=[inexact, *result["rows"][1:]]),
            "microsecond precision",
        ),
        (
            report,
            dict(result, destination=dict(DB, databaseOid=1)),
            "enrolled PostgreSQL destination",
        ),
        (
            report,
            dict(result, rows=result["rows"][:-1]),
            "reviewed versions and checksums",
        ),
        (
            report,
            dict(
                result,
                after=dict(result["after"], observedAt="2026-01-01T00:00:04.999999Z"),
            ),
            "predates Job completion",
        ),
        (
            report,
            dict(result, before=dict(result["before"], databaseOid=1)),
            "pre-run snapshot differs",
        ),
        (
            report,
            dict(result, after=dict(result["after"], ssl=False)),
            "post-run snapshot differs",
        ),
        (report, dict(result, jobUid="replacement"), "original Job UID differs"),
        (report, dict(result, mountedCa=None), "original Job mounted PostgreSQL CA"),
        (report, dict(result, connection=None), "original Job mounted PostgreSQL CA"),
        (
            report,
            dict(
                result,
                mountedCa=dict(
                    result["mountedCa"], unchangedThrough="2026-01-01T00:00:01.050999Z"
                ),
            ),
            "original Job mounted PostgreSQL CA",
        ),
        (report, dict(result, pod=None), "original Job Pod"),
        (
            report,
            dict(
                result, pod=dict(pod, controller=dict(pod["controller"], uid="other"))
            ),
            "original Job Pod ownership",
        ),
        (
            report,
            dict(
                result,
                pod=dict(pod, createAudit=dict(pod["createAudit"], creatorUid="other")),
            ),
            "original Job Pod create audit",
        ),
        (report, dict(result, audit=None), "original Job audit"),
        (
            report,
            dict(result, audit=dict(audit, creatorUid="other")),
            "original Job audit",
        ),
        (
            report,
            dict(result, audit=dict(audit, requestDigest="wrong")),
            "original Job audit",
        ),
        (report, dict(result, rows=mixed), "different PostgreSQL transaction"),
        (
            report,
            dict(result, execute=dict(insert, txid=OTHER_XID)),
            "completed INSERT",
        ),
        (
            report,
            dict(result, execute=dict(insert, session_id="abc.1")),
            "PostgreSQL session",
        ),
        (
            report,
            dict(result, connection=dict(result["connection"], destinationPort=5433)),
            "PostgreSQL socket",
        ),
        (
            report,
            dict(
                result,
                connection=dict(
                    result["connection"], closedAt="2026-01-01T00:00:02.001Z"
                ),
            ),
            "PostgreSQL socket",
        ),
        (
            report,
            dict(
                result,
                authorized=dict(login, remote_host="10.244.0.23"),
                execute=dict(insert, remote_host="10.244.0.23"),
            ),
            "PostgreSQL socket",
        ),
        (report, dict(result, authorized=None), "PostgreSQL TLS authorization"),
        (report, result, held),
    ):
        sign_database_observation(observation, scope, evidence, w.database_key)
        if evidence is result and scope is report:
            assert (
                verify_observation(w.enrollment, report, w.jobs[NAME], observation)
                == result
            )
        assert main(args) == 1
        refusal = capsys.readouterr()
        assert not refusal.out and reason in refusal.err
        assert "[migration-hold]" in refusal.err and "Do not resubmit" in refusal.err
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


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [selection], indirect=True)
@pytest.mark.parametrize("ambient", ["outside", "unset"])
def test_session_custody(checkout, monkeypatch, capsys, ambient):
    w, rows = prepared_session(checkout, monkeypatch, capsys)
    outside = w.session.parent / "elsewhere"
    outside.mkdir(mode=0o700)
    if ambient == "outside":
        monkeypatch.setenv("TMPDIR", str(outside))
    else:
        monkeypatch.delenv("TMPDIR", raising=False)
    for step in (*STEPS, "preview-migration", "observe-migration"):
        with creations(monkeypatch) as files:
            status = main([step, str(w.session)])
        check_custody(files, w.session)
        result = capsys.readouterr()
        assert "test-token" not in result.out + result.err
        if step == "observe-migration":
            assert status == 1 and not result.out
            assert "attribution is held" in result.err
        else:
            assert status == 0, result.err
            if step == "preview-migration":
                sign_original(w, json.loads(result.out), rows)
        assert len(w.patches) == len(w.posts) == 2
    with replace_reader(w, monkeypatch), creations(monkeypatch) as files:
        assert main(["preview-migration", str(w.session)]) == 0
        retained = json.loads(capsys.readouterr().out)
    check_custody(files, w.session)
    assert verify_preview(w.enrollment, retained) == DB
    assert len(w.patches) == len(w.posts) == 2


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [selection], indirect=True)
def test_refuse_unusable_session(checkout, monkeypatch, capsys):
    w = Wire(checkout, monkeypatch)
    mkdir = os.mkdir

    def deny(path, *args, **kwargs):
        if Path(path).parent == w.session:
            raise PermissionError("private-storage-canary")
        return mkdir(path, *args, **kwargs)

    monkeypatch.setattr(os, "mkdir", deny)
    for step in (*STEPS, "preview-migration", "observe-migration"):
        with creations(monkeypatch) as files:
            assert main([step, str(w.session)]) == 1
        capture = capsys.readouterr()
        assert not capture.out and "private-storage-canary" not in capture.err
        assert "[input-output]" in capture.err and "private session" in capture.err
        assert not files and not w.patches and not w.posts and not w.api.calls
