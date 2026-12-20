"""Retained migration attribution checks."""

import json

import pytest
from handoff.installer.migration import verify_observation
from migration_ledger_model import AttributionRefused, attribute_recorded_effect
from migration_wire import (
    UID,
)

from .client import parse_report, recovery_command, run_candidate_cli, run_cli
from .evidence import (
    database_observation,
    sign_database_observation,
)
from .migration_capture import signed_capture
from .release import DATABASE_DESTINATION, migration_release


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_holds_signed_ledger_for_other_database(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "database-observation"
    evidence = database_observation(
        file,
        preview,
        api,
        key,
        destination={**DATABASE_DESTINATION, "systemIdentifier": "7590053841817610001"},
    )
    api.calls.clear()
    result = run_cli(cwd, recovery_command(command, evidence))
    assert result.returncode == 1 and "enrolled PostgreSQL destination" in result.stderr
    assert not result.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_holds_replaced_destination_enrollment(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    enrollment = tmp_path / "migration-destination.json"
    replacement = json.loads(enrollment.read_bytes())
    replacement["destination"]["systemIdentifier"] = "7590053841817610001"
    enrollment.write_text(json.dumps(replacement))
    evidence = database_observation(
        tmp_path / "database-observation",
        preview,
        api,
        key,
        destination=replacement["destination"],
    )
    api.calls.clear()
    result = run_cli(cwd, recovery_command(command, evidence))
    assert result.returncode == 1 and "authorization differs" in result.stderr
    assert not result.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recorded_migration_holds_when_original_job_was_a_noop(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    api.other_migrator = True
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    assert api.job["status"]["succeeded"] == 1 and api.effects() == 1
    assert len(api.inserts) == 1
    statement = api.inserts[0]
    assert statement["remote_host"] != api.connection["sourceAddress"]
    assert api.ledger(with_xmin=True)[0]["xmin"] == statement["txid"]
    evidence = database_observation(
        tmp_path / "database-observation",
        preview,
        api,
        key,
        connection=api.connection,
        execute=statement,
    )
    api.calls.clear()
    recovery = recovery_command(command, evidence)
    installed = run_cli(cwd, recovery)
    assert installed.returncode == 1 and "PostgreSQL socket" in installed.stderr
    assert "Do not resubmit" in installed.stderr and not installed.stdout
    pins = json.loads((tmp_path / "migration-destination.json").read_bytes())
    proof = json.loads((tmp_path / "database-observation").read_bytes())["result"]
    with pytest.raises(AttributionRefused, match="original Job PostgreSQL session"):
        attribute_recorded_effect(proof, preview, api.job, pins)
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "invalid_audit",
    [
        {
            "username": "system:serviceaccount:perf-platform:rival",
            "creatorUid": "rival",
        },
        {
            "impersonatedUser": {
                "username": "system:serviceaccount:kube-system:job-controller"
            }
        },
        {"responseUid": "pod-with-a-different-uid"},
    ],
    ids=["rival-created-pod", "impersonation", "different-response-uid"],
)
def test_recorded_migration_requires_controller_pod_create_audit(
    wire, tmp_path, invalid_audit
):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "database-observation"
    evidence = database_observation(file, preview, api, key)
    result = json.loads(file.read_bytes())["result"]
    result["pod"]["createAudit"].update(invalid_audit)
    sign_database_observation(file, preview, result, key)
    api.calls.clear()
    recovery = recovery_command(command, evidence)
    refused = run_cli(cwd, recovery)
    assert refused.returncode == 1 and "original Job Pod create audit" in refused.stderr
    assert "Do not resubmit" in refused.stderr
    pins = json.loads((tmp_path / "migration-destination.json").read_bytes())
    with pytest.raises(AttributionRefused, match="original Job Pod create audit"):
        attribute_recorded_effect(result, preview, api.job, pins)
    assert not refused.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "invalid_ca",
    [
        {"digest": "sha256:" + "e" * 64},
        {"path": "/etc/perfeng/postgres-trust/other.pem"},
        {"observedAt": "2026-01-01T00:00:00.950Z"},
        {"unchangedThrough": "2026-01-01T00:00:01.049Z"},
    ],
    ids=[
        "different-bytes",
        "different-path",
        "after-container-start",
        "gap-before-authorization",
    ],
)
def test_recorded_migration_requires_enrolled_ca_in_original_pod(
    wire, tmp_path, invalid_ca
):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "database-observation"
    evidence = database_observation(file, preview, api, key)
    result = json.loads(file.read_bytes())["result"]
    result["mountedCa"].update(invalid_ca)
    sign_database_observation(file, preview, result, key)
    api.calls.clear()
    recovery = recovery_command(command, evidence)
    refused = run_cli(cwd, recovery)
    assert (
        refused.returncode == 1
        and "original Job mounted PostgreSQL CA" in refused.stderr
    )
    assert "Do not resubmit" in refused.stderr
    pins = json.loads((tmp_path / "migration-destination.json").read_bytes())
    with pytest.raises(AttributionRefused, match="original Job mounted PostgreSQL CA"):
        attribute_recorded_effect(result, preview, api.job, pins)
    assert not refused.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("event", ["ledger-row", "post-run-snapshot"])
def test_recorded_migration_requires_database_event_order(wire, tmp_path, event):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "database-observation"
    evidence = database_observation(file, preview, api, key)
    result = json.loads(file.read_bytes())["result"]
    if event == "ledger-row":
        result["rows"][0]["applied_at"] = "2026-01-01T00:00:01.049999Z"
        diagnostic = "migration ledger differs"
    else:
        result["after"]["observedAt"] = "2026-01-01T00:00:02.000900Z"
        diagnostic = "post-run database observation predates completed ledger INSERT"
    sign_database_observation(file, preview, result, key)
    api.calls.clear()
    recovery = recovery_command(command, evidence)
    refused = run_cli(cwd, recovery)
    assert "Do not resubmit" in refused.stderr
    assert refused.returncode == 1 and diagnostic in refused.stderr
    pins = json.loads((tmp_path / "migration-destination.json").read_bytes())
    with pytest.raises(AttributionRefused, match=diagnostic):
        attribute_recorded_effect(result, preview, api.job, pins)
    assert not refused.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recorded_migration_requires_original_attempt_and_row_transaction(
    wire, tmp_path
):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "database-observation"
    evidence = database_observation(file, preview, api, key)
    result = json.loads(file.read_bytes())["result"]
    cases = (
        (
            {"audit": {**result["audit"], "attempt": "second"}},
            "original Job audit",
        ),
        (
            {"rows": [{**row, "xmin": row["xmin"] + 1} for row in result["rows"]]},
            "different PostgreSQL transaction",
        ),
        (
            {
                "after": {
                    **result["after"],
                    "transaction": {**result["after"]["transaction"], "status": None},
                }
            },
            "no proven commit",
        ),
        (
            {
                "rows": [
                    {**row, "applied_at": "2026-01-01T00:00:03Z"}
                    for row in result["rows"]
                ]
            },
            "migration ledger differs",
        ),
    )
    api.calls.clear()
    recovery = recovery_command(command, evidence)
    for changed, diagnostic in cases:
        sign_database_observation(file, preview, {**result, **changed}, key)
        installed = run_cli(cwd, recovery)
        assert installed.returncode == 1 and not installed.stdout
        assert diagnostic in installed.stderr and "Do not resubmit" in installed.stderr
        if "audit" in changed:
            pins = json.loads((tmp_path / "migration-destination.json").read_bytes())
            with pytest.raises(AttributionRefused, match=diagnostic):
                attribute_recorded_effect({**result, **changed}, preview, api.job, pins)
    sign_database_observation(
        file,
        preview,
        {
            "jobUid": UID,
            "database": "perfeng",
            "schema": "perfeng_control",
            "tlsVerified": True,
            "emptyBeforeCreate": True,
            "rows": api.ledger(),
        },
        key,
    )
    legacy = run_cli(cwd, recovery)
    assert legacy.returncode == 1 and "evidence version 2" in legacy.stderr
    assert not legacy.stdout
    sign_database_observation(file, preview, result, key)
    (tmp_path / "migration-destination.json").unlink()
    unenrolled = run_cli(cwd, recovery)
    assert unenrolled.returncode == 1
    assert "enrolled PostgreSQL destination unavailable" in unenrolled.stderr
    assert not unenrolled.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.parametrize(
    "section, change",
    [
        ("mountedCa", {"podUid": "different-pod"}),
        ("mountedCa", {"digest": "sha256:" + "a" * 64}),
        ("mountedCa", {"path": "/etc/perfeng/postgres-trust/other.pem"}),
        ("mountedCa", {"observedAt": "2026-01-01T00:00:00.699999Z"}),
        ("mountedCa", {"observedAt": "2026-01-01T00:00:00.925001Z"}),
        ("mountedCa", {"containerStartedAt": "2026-01-01T00:00:01.000001Z"}),
        ("mountedCa", {"unchangedThrough": "2026-01-01T00:00:01.050999Z"}),
        ("mountedCa", {"unchangedThrough": None}),
        ("mountedCa", {"observedAt": "2026-01-01T00:00:00.900"}),
        ("connection", {"podUid": "different-pod"}),
        ("connection", {"openedAt": "2026-01-01T00:00:01.051Z"}),
        ("connection", {"openedAt": None}),
    ],
)
def test_signed_ca_conflict(tmp_path, section, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result[section].update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="original Job mounted PostgreSQL CA"):
        verify_observation(enrollment, preview, job, path)


def test_signed_ca_covers_authorization_millisecond(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["mountedCa"].update(
        observedAt=result["pod"]["createAudit"]["stageTimestamp"],
        containerStartedAt=result["connection"]["openedAt"],
        unchangedThrough="2026-01-01T00:00:01.051Z",
    )
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result


@pytest.mark.parametrize(
    "section, change",
    [
        ("pod", {"ip": "10.244.0.23"}),
        ("connection", {"sourceAddress": "10.244.0.23"}),
        ("connection", {"sourcePort": 41513}),
        ("connection", {"sourcePort": 41512.0}),
        ("connection", {"destinationAddress": "10.244.0.23"}),
        ("connection", {"destinationPort": 5433}),
        ("connection", {"destinationPort": 5432.0}),
        ("connection", {"closedAt": None}),
        ("connection", {"closedAt": "2026-01-01T00:00:03"}),
        ("connection", {"closedAt": "2026-01-01T00:00:02.001Z"}),
        ("connection", {"closedAt": "2026-01-01T00:00:05.000001Z"}),
    ],
)
def test_signed_socket_conflict(tmp_path, section, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result[section].update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="PostgreSQL socket"):
        verify_observation(enrollment, preview, job, path)


def test_signed_socket_truncation_boundaries(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["connection"].update(
        openedAt="2026-01-01T00:00:01.050999Z",
        closedAt="2026-01-01T00:00:02.001001Z",
    )
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result
    for outside in ("2026-01-01T00:00:01.050998Z", result["connection"]["closedAt"]):
        result["rows"][0]["applied_at"] = outside
        sign_database_observation(path, preview, result, key)
        with pytest.raises(ValueError, match="migration ledger differs"):
            verify_observation(enrollment, preview, job, path)


def test_signed_socket_insert_after_job_completion(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["execute"]["timestamp"] = "2026-01-01 00:00:03.000 UTC"
    result["connection"]["closedAt"] = result["after"]["observedAt"]
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="PostgreSQL socket"):
        verify_observation(enrollment, preview, job, path)


@pytest.mark.parametrize(
    "applied, accepted",
    [
        ("01.050499", False),
        ("01.050500", True),
        ("02.001499", True),
        ("02.001500", False),
        ("02.001501", False),
    ],
)
def test_recorded_socket_window(tmp_path, applied, accepted):
    enrollment, preview, job, _, result, _ = signed_capture(tmp_path)
    pins = json.loads((enrollment / "migration-destination.json").read_bytes())
    result["connection"].update(
        openedAt="2026-01-01T00:00:01.050500Z",
        closedAt="2026-01-01T00:00:02.001500Z",
    )
    value = f"2026-01-01T00:00:{applied}Z"
    result["rows"][0]["applied_at"] = value
    if accepted:
        rows = attribute_recorded_effect(result, preview, job, pins)
        assert rows[0]["applied_at"] == value
    else:
        with pytest.raises(AttributionRefused, match="migration ledger differs"):
            attribute_recorded_effect(result, preview, job, pins)


def test_recorded_socket_closed_by_snapshot(tmp_path):
    enrollment, preview, job, _, result, _ = signed_capture(tmp_path)
    pins = json.loads((enrollment / "migration-destination.json").read_bytes())
    result["connection"]["closedAt"] = "2026-01-01T00:00:05.000001Z"
    with pytest.raises(AttributionRefused, match="socket"):
        attribute_recorded_effect(result, preview, job, pins)


def test_signed_socket_opening_precision(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["rows"][0]["applied_at"] = "2026-01-01T00:00:01.050000Z"
    result["connection"]["openedAt"] = "2026-01-01T00:00:01.050000100Z"
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="socket timestamps.*microsecond precision"):
        verify_observation(enrollment, preview, job, path)
    pins = json.loads((enrollment / "migration-destination.json").read_bytes())
    with pytest.raises(AttributionRefused, match="microsecond precision"):
        attribute_recorded_effect(result, preview, job, pins)


@pytest.mark.parametrize(
    "applied",
    [
        "2026-01-01T00:00:02.0005001Z",
        "2026-01-01T01:00:02,000500001+01:00",
        "2026-01-01T00:00:02.0005000000001+00:00",
    ],
)
def test_signed_row_precision(tmp_path, applied):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["rows"][0]["applied_at"] = applied
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="microsecond precision"):
        verify_observation(enrollment, preview, job, path)
    pins = json.loads((enrollment / "migration-destination.json").read_bytes())
    with pytest.raises(AttributionRefused, match="microsecond precision"):
        attribute_recorded_effect(result, preview, job, pins)


def test_signed_exact_microseconds(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["connection"]["openedAt"] = "2026-01-01T00:00:01.050001000Z"
    result["rows"][0]["applied_at"] = "2026-01-01T01:00:01,050001000+01:00"
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result
    pins = json.loads((enrollment / "migration-destination.json").read_bytes())
    rows = attribute_recorded_effect(result, preview, job, pins)
    assert rows[0]["applied_at"] == result["rows"][0]["applied_at"]


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recovery_rejects_inexact_socket_opening(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "readback"
    evidence = database_observation(file, preview, api, key)
    result = json.loads(file.read_bytes())["result"]
    result["connection"]["openedAt"] = "2026-01-01T00:00:01.050000100Z"
    result["rows"][0]["applied_at"] = "2026-01-01T00:00:01.050000Z"
    sign_database_observation(file, preview, result, key)
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    api.calls.clear()
    refused = run_cli(fresh, recovery_command(command, evidence))
    assert refused.returncode == 1 and not refused.stdout
    assert "microsecond precision" in refused.stderr
    assert "Do not resubmit" in refused.stderr
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == len(api.fence_updates) == api.effects() == 1
