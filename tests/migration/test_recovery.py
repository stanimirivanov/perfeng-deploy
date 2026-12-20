"""Retained migration recovery checks."""

import json
from copy import deepcopy
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from handoff.installer.migration import verify_observation
from migration_ledger_model import (
    AttributionRefused,
    attribute_recorded_effect,
    job_audit_observation,
)
from migration_wire import (
    FENCE_PATH,
    NAME,
    PATH,
    UID,
    stored_job,
)

from .client import (
    parse_report,
    recovery_command,
    run_candidate_cli,
    run_cli,
    separate_command,
)
from .evidence import (
    attribution_held,
    database_observation,
    model_recovery,
    recorded_result,
    sign_database_observation,
)
from .migration_capture import signed_capture
from .release import migration_release


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_lost_create_ack_recovers_original_job_and_sql_effect(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    body = preview["requestBody"].encode()
    assert preview["job"] == NAME and body.endswith(b"\n")
    assert preview["requestDigest"] == "sha256:" + sha256(body).hexdigest()
    enrollment = tmp_path / "migration-destination.json"
    canonical = (
        json.dumps(json.loads(enrollment.read_bytes()), indent=2, sort_keys=True) + "\n"
    ).encode()
    enrollment_digest = "sha256:" + sha256(canonical).hexdigest()
    assert preview["destination-enrollment-digest"] == enrollment_digest
    assert (
        json.loads(body)["metadata"]["annotations"][
            "perfeng.io/destination-enrollment-digest"
        ]
        == enrollment_digest
    )
    assert b"\\u00e9" in body and b"<input> &" in body
    result = parse_report(
        run_candidate_cli(
            cwd, [*args, "--authorization", str(grant), "--submit", str(writer)]
        )
    )
    assert result["submission"] == "unacknowledged"
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert api.calls.index(("PUT", FENCE_PATH)) < api.calls.index(("POST", PATH))
    assert api.requests == [(PATH, body, "Bearer writer-token")]
    assert api.accepted == [UID]
    assert api.effects() == 1
    fresh = tmp_path / "fresh-empty-directory"
    fresh.mkdir()
    enrollment.write_bytes(canonical)
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    api.calls.clear()
    recovery = recovery_command([*args, "--authorization", str(grant)], evidence)
    installed = run_cli(fresh, recovery)
    assert attribution_held(installed)
    verified = parse_report(model_recovery(api, preview, recovery, installed))
    assert verified["checkpoint"] == {
        "descriptor": preview["descriptor"],
        "target-uid": preview["target-uid"],
        "ledger-digest": preview["ledger-digest"],
        "destination-enrollment-digest": enrollment_digest,
        "jobUid": UID,
        "rowCount": len(api.ledger()),
        "eligibleForC11": False,
    }
    assert (verified["jobUid"], verified["state"], verified["ledger"]) == (
        UID,
        "attributed-in-recorder",
        api.ledger(),
    )
    assert len(api.requests) == 1 and len(api.accepted) == 1 and api.effects() == 1
    assert all(method == "GET" for method, _ in api.calls)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recorded_migration_holds_when_job_create_response_uid_differs(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    original = tmp_path / "original-observation"
    database_observation(original, preview, api, key)
    original_result = json.loads(original.read_bytes())["result"]
    assert original_result["jobUid"] == UID

    api.job_create_audit["responseObject"]["metadata"]["uid"] = "different-job-uid"
    changed = tmp_path / "changed-observation"
    evidence = database_observation(changed, preview, api, key)
    assert json.loads(changed.read_bytes())["result"] == {
        **original_result,
        "jobUid": "different-job-uid",
    }

    api.calls.clear()
    recovery = recovery_command(command, evidence)
    refused = model_recovery(api, preview, recovery, run_cli(cwd, recovery))
    assert refused.returncode == 1 and "original Job UID differs" in refused.stderr
    assert not refused.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.accepted == [UID] and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_absent_job_after_lost_create_ack_holds_in_fresh_process(wire, tmp_path):
    api, cwd, args, _, grant, writer, _ = wire
    command = [*args, "--authorization", str(grant)]
    api.ack = "lost-before-accept"
    first = run_candidate_cli(cwd, [*command, "--submit", str(writer)])
    assert parse_report(first)["submission"] == "unacknowledged"
    assert len(api.requests) == 1 and not api.accepted and api.effects() == 0

    fresh, submit = separate_command(tmp_path, [*command, "--submit", str(writer)])
    api.calls.clear()
    result = run_candidate_cli(fresh, submit)
    assert result.returncode == 1 and "hold" in result.stderr
    assert all(method == "GET" for method, _ in api.calls)
    evidence = str(tmp_path / "unavailable-observation")
    # The installed CLI must also hold after the simulated lost Job response.
    api.calls.clear()
    result = run_cli(fresh, submit)
    assert result.returncode == 1 and "migration submission is held" in result.stderr
    assert not api.calls
    result = run_cli(fresh, recovery_command(submit[:-2], evidence))
    assert result.returncode == 1 and "Job is absent" in result.stderr
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert len(api.requests) == 1 and not api.accepted and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_legacy_authorization_only_observes_original_job(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    legacy = json.loads(grant.read_bytes())["items"][:2]
    grant.write_text(json.dumps({"items": legacy}))
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    api.fence = None
    api.calls.clear()
    held = run_cli(cwd, [*command, "--recover", evidence])
    assert attribution_held(held)
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    api.job = None
    api.calls.clear()
    refused = run_cli(cwd, [*command, "--submit", str(writer)])
    assert refused.returncode == 1 and "migration submission is held" in refused.stderr
    assert not api.calls
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert len(api.requests) == 1 and api.accepted == [UID] and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_ambiguous_migration_readbacks_hold_without_resubmitting(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    original = deepcopy(api.job)
    file = tmp_path / "result"
    command = recovery_command(command, database_observation(file, preview, api, key))
    foreign = deepcopy(original)
    foreign["metadata"]["ownerReferences"] = []
    replaced = stored_job(json.loads(preview["requestBody"]), "replacement")
    for job, diagnostic in (
        (None, "Job is absent"),
        (dict(original, kind="Pod"), "unexpected migration Job response"),
        (
            dict(original, status=dict(original["status"], succeeded=1.0)),
            "no verified successful completion",
        ),
        (replaced, "original Job UID"),
        (foreign, "ownership"),
    ):
        api.job = job
        result = run_cli(cwd, command)
        assert result.returncode == 1 and diagnostic in result.stderr
    api.job = deepcopy(original)
    api.job["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] = 31
    assert "API defaults differ" in run_cli(cwd, command).stderr
    api.job = original
    file.unlink()
    assert run_cli(cwd, command).returncode == 1
    wrong = [{**row, "sha256": "0" * 64} for row in api.ledger(with_xmin=True)]
    database_observation(file, preview, api, key, rows=wrong)
    assert "ledger does not match" in run_cli(cwd, command).stderr
    database_observation(file, preview, api, ec.generate_private_key(ec.SECP256R1()))
    assert "signature is invalid or unauthorized" in run_cli(cwd, command).stderr
    assert len(api.requests) == 1 and len(api.accepted) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_native_audit_defaults_and_unset_template_timestamp(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    del api.job["spec"]["template"]["metadata"]["creationTimestamp"]
    original = api.job_create_audit
    original["requestURI"] += "?timeout=20s"
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    assert attribution_held(run_cli(cwd, recovery_command(command, evidence)))

    for query in ("?dryRun=All", "?timeout=20s&dryRun=All"):
        event = {**original, "requestURI": PATH + query}
        with pytest.raises(AttributionRefused):
            job_audit_observation(event, preview)
    changed = deepcopy(original)
    changed["requestObject"]["spec"]["parallelism"] = 2
    with pytest.raises(AttributionRefused):
        job_audit_observation(changed, preview)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_accepted_job_disappears_after_lost_reply(wire, tmp_path):
    """The same absent readback can hide one committed database effect."""
    api, cwd, args, preview, grant, writer, key = wire
    submit = [*args, "--authorization", str(grant), "--submit", str(writer)]
    fresh, saved = separate_command(tmp_path, submit)
    first = parse_report(run_candidate_cli(cwd, submit))
    assert first["submission"] == "unacknowledged"
    assert api.accepted == [UID] and api.effects() == 1
    original = api.job
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    recovery = recovery_command(saved[:-2], evidence)
    api.calls.clear()
    api.writer_calls.clear()
    path = f"{PATH}/{NAME}"
    api.after_get[path] = lambda: setattr(api, "job", None)
    changed = run_cli(fresh, recovery)
    assert changed.returncode == 1 and not changed.stdout
    assert "Job changed during recovery" in changed.stderr
    assert api.calls.count(("GET", path)) == 2

    check_absent_replay(api, fresh, saved, recovery)
    api.job = original
    assert attribution_held(run_cli(fresh, recovery))
    assert all(method == "GET" for method, _ in api.calls)
    assert not api.writer_calls
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert api.requests == [
        (PATH, preview["requestBody"].encode(), "Bearer writer-token")
    ]
    assert api.accepted == [UID] and api.effects() == 1


def check_absent_replay(api, fresh, saved, recovery):
    assert api.job is None
    absent = run_cli(fresh, recovery)
    assert absent.returncode == 1 and not absent.stdout
    assert "Job is absent" in absent.stderr and "Do not resubmit" in absent.stderr
    repeated = run_cli(fresh, saved)
    assert repeated.returncode == 1 and "submission is held" in repeated.stderr
    replay = run_candidate_cli(fresh, saved)
    assert replay.returncode == 1 and "consumed" in replay.stderr


@pytest.mark.parametrize(
    "observed, accepted",
    [
        ("2026-01-01T00:00:04.999999Z", False),
        ("2026-01-01T01:00:04.999999+01:00", False),
        ("2026-01-01T00:00:05Z", True),
        ("2025-12-31T19:00:05-05:00", True),
        ("2026-01-01T00:00:05.000001Z", True),
    ],
)
def test_signed_snapshot_job_completion(tmp_path, observed, accepted):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    job["status"]["completionTime"] = "2026-01-01T00:00:05Z"
    result["after"]["observedAt"] = observed
    sign_database_observation(path, preview, result, key)
    if accepted:
        assert verify_observation(enrollment, preview, job, path) == result
    else:
        with pytest.raises(ValueError, match="predates Job completion"):
            verify_observation(enrollment, preview, job, path)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recovery_rejects_snapshot_before_job_completion(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    api.job["status"]["completionTime"] = "2026-01-01T00:00:06Z"
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    check_recovery_hold(api, tmp_path, command, evidence, "predates Job completion")


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recovery_rejects_foreign_snapshot(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    result = recorded_result(preview, api)
    result["after"]["databaseOid"] += 1
    evidence = sign_database_observation(tmp_path / "readback", preview, result, key)
    check_recovery_hold(api, tmp_path, command, evidence, "post-run snapshot differs")


def check_recovery_hold(api, tmp_path, command, evidence, reason):
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    api.calls.clear()
    refused = run_cli(fresh, recovery_command(command, evidence))
    assert refused.returncode == 1 and not refused.stdout
    assert reason in refused.stderr
    assert "Do not resubmit" in refused.stderr
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == len(api.fence_updates) == api.effects() == 1


@pytest.mark.parametrize("count", [True, 1.0, "1", None, 0, 2])
def test_job_success_count(tmp_path, count):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"]["succeeded"] = count
    with pytest.raises(ValueError, match="no verified successful completion"):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match="succeeded"):
        recorded_rows(enrollment, preview, job, result)


@pytest.mark.parametrize("field", ["active", "terminating"])
@pytest.mark.parametrize("count", [1, -1, False, 0.0, "0", None])
def test_job_unfinished_pod_count(tmp_path, field, count):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"][field] = count
    with pytest.raises(ValueError, match=rf"status\.{field}.*integer zero"):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match=field):
        recorded_rows(enrollment, preview, job, result)


@pytest.mark.parametrize(
    "counts", [{}, {"active": 0}, {"terminating": 0}, {"active": 0, "terminating": 0}]
)
def test_job_no_unfinished_pods(tmp_path, counts):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"].update(counts)
    assert verify_observation(enrollment, preview, job, path) == result
    check_recorded_rows(enrollment, preview, job, result)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "field, value",
    [
        pytest.param("active", 1, id="active"),
        pytest.param("terminating", 1, id="terminating"),
        pytest.param("failed", 1, id="failed"),
        pytest.param(
            "uncountedTerminatedPods", {"succeeded": ["another-pod"]}, id="uncounted"
        ),
    ],
)
def test_recovery_rejects_unfinished_pods(wire, tmp_path, field, value):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    api.job["status"][field] = value
    check_recovery_hold(api, tmp_path, command, evidence, f"status.{field}")
    assert api.calls.count(("GET", f"{PATH}/{NAME}")) == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("count", [True, 1.0])
def test_job_success_count_changes_during_recovery(wire, tmp_path, count):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    path = f"{PATH}/{NAME}"
    api.after_get[path] = lambda: api.job["status"].update(succeeded=count)
    check_recovery_hold(api, tmp_path, command, evidence, "Job changed during recovery")
    assert api.calls.count(("GET", path)) == 2


@pytest.mark.parametrize(
    "extra",
    [
        {"type": "Complete", "status": "False"},
        {"type": "Complete", "status": "True"},
        {"type": "Failed", "status": "True"},
        {"type": "FailureTarget", "status": "True"},
        {"type": "FailureTarget", "status": "Unknown"},
        {"type": "Suspended", "status": "True"},
        {"type": "SuccessCriteriaMet", "status": "False"},
        {"type": "Failed", "status": False},
        {"type": "Failed ", "status": "True"},
        {"type": "Failed"},
        {"type": [], "status": "False"},
    ],
)
def test_conflicting_job_conditions(tmp_path, extra):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"]["conditions"].append(extra)
    with pytest.raises(ValueError, match="no verified successful completion"):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match="condition"):
        recorded_rows(enrollment, preview, job, result)


@pytest.mark.parametrize("conditions", [None, {}, [], [None]])
def test_job_unverified_conditions(tmp_path, conditions):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"]["conditions"] = conditions
    with pytest.raises(
        ValueError, match="Job conditions|no verified successful completion"
    ):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match="condition"):
        recorded_rows(enrollment, preview, job, result)


def test_job_requires_completion_after_success_criteria(tmp_path):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    conditions = [
        {"type": "SuccessCriteriaMet", "status": "True"},
        {"type": "Suspended", "status": "False"},
        {"type": "FailureTarget", "status": "False"},
        {"type": "Failed", "status": "False"},
    ]
    job["status"]["conditions"] = conditions
    with pytest.raises(ValueError, match="no verified successful completion"):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match="condition"):
        recorded_rows(enrollment, preview, job, result)
    conditions.append({"type": "Complete", "status": "True"})
    assert verify_observation(enrollment, preview, job, path) == result
    check_recorded_rows(enrollment, preview, job, result)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recovery_rejects_failure_target(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    api.job["status"]["conditions"].insert(
        0, {"type": "FailureTarget", "status": "True"}
    )
    check_recovery_hold(
        api, tmp_path, command, evidence, "no verified successful completion"
    )


def check_recorded_rows(enrollment, preview, job, result):
    assert recorded_rows(enrollment, preview, job, result) == [
        {key: row[key] for key in ("version", "sha256", "applied_at")}
        for row in result["rows"]
    ]


def recorded_rows(enrollment, preview, job, result):
    pins = json.loads((enrollment / "migration-destination.json").read_bytes())
    return attribute_recorded_effect(result, preview, job, pins)


@pytest.mark.parametrize(
    "field, value",
    [
        ("startTime", "2026-01-01T00:00:00.000001Z"),
        ("startTime", "2026-01-01T00:00Z"),
        ("startTime", None),
        ("completionTime", "2026-01-01T00:00:02"),
        ("completionTime", "2026-01-01T01:00:02+00:60"),
        ("completionTime", "2026-01-01T01:00:02,500+01:00"),
        ("completionTime", "2026-01-01T01:00:02+00:59:59.999999"),
    ],
)
def test_job_requires_whole_seconds(tmp_path, field, value):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"][field] = value
    with pytest.raises(ValueError, match=f"{field}.*whole seconds"):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match=f"{field}.*whole seconds"):
        recorded_rows(enrollment, preview, job, result)


def test_job_exact_seconds_preserve_offsets(tmp_path):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"].update(
        startTime="2025-12-31T19:00:00.000000000-05:00",
        completionTime="2026-01-01T01:00:02+01:00",
    )
    assert verify_observation(enrollment, preview, job, path) == result
    check_recorded_rows(enrollment, preview, job, result)


def test_job_fraction_cannot_extend_insert_window(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["execute"]["timestamp"] = "2026-01-01 00:00:03.000 UTC"
    result["connection"]["closedAt"] = result["after"]["observedAt"]
    sign_database_observation(path, preview, result, key)
    with pytest.raises(AttributionRefused, match="completed ledger INSERT"):
        recorded_rows(enrollment, preview, job, result)
    job["status"]["completionTime"] = "2026-01-01T00:00:02.000001Z"
    with pytest.raises(ValueError, match="completionTime.*whole seconds"):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match="completionTime.*whole seconds"):
        recorded_rows(enrollment, preview, job, result)


@pytest.mark.parametrize(
    "change, reason",
    [
        ({"startTime": "2026-01-01T00:00:03Z"}, "out of order"),
        ({"completionTime": "9999-12-31T23:59:59Z"}, "outside supported range"),
    ],
)
def test_recorded_job_window_bounds(tmp_path, change, reason):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"].update(change)
    with pytest.raises(ValueError, match=reason):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match=reason):
        recorded_rows(enrollment, preview, job, result)


def test_recorded_start_second_overflow(tmp_path):
    enrollment, preview, job, _, result, _ = signed_capture(tmp_path)
    # The start precedes completion in UTC, but its local second cannot advance.
    job["status"].update(
        startTime="9999-12-31T23:59:59+01:00", completionTime="9999-12-31T23:00:00Z"
    )
    with pytest.raises(AttributionRefused, match="outside supported range"):
        recorded_rows(enrollment, preview, job, result)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recovery_rejects_fractional_job_time(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    api.job["status"]["completionTime"] = "2026-01-01T00:00:02.000001Z"
    check_recovery_hold(api, tmp_path, command, evidence, "completionTime")
