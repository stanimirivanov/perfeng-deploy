"""Replay the private native observations from one disposable migration qualification."""

import json
import os
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import pytest
from migration_ledger_model import (
    AttributionRefused,
    attribute_recorded_effect,
    job_audit_observation,
)

from handoff.canonical_json import Encoding, encode, parse_json
from handoff.installer.migration import verify_observation
from qualification.e3 import review_capture
from .evidence import sign_database_observation
from .migration_capture import (
    alter_network,
    alter_pod,
    corrupt_capture,
    native_capture,
    signed_capture,
)
from .runtime_capture import check_controller, check_runtime


@pytest.mark.integration
def test_retained_migration_original_transaction():
    location = os.environ.get("PERFENG_MIGRATION21_EVIDENCE")
    if not location:
        pytest.skip("requires native disposable migration observations")
    private_replay(Path(location), positive=False)


@pytest.mark.integration
def test_retained_migration_admission():
    location = os.environ.get("PERFENG_MIGRATION120_POSITIVE")
    if not location:
        pytest.skip("requires a separately authorized positive control")
    private_replay(Path(location), positive=True)


def private_replay(directory, *, positive):
    from preparation.migration_guard import read_window

    try:
        replay(
            directory,
            admission=read_window(directory, "positive.json") if positive else None,
        )
    except (
        AssertionError,
        OSError,
        OverflowError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
    ):
        pytest.fail(
            "Migration evidence unverified. Keep dispatch held and review private evidence.",
            pytrace=False,
        )


def replay(directory, admission=None):
    def read(name):
        return parse_json((directory / name).read_bytes())

    enrollment = Path(os.environ["PERFENG_MIGRATION21_ENROLLMENT"]).resolve(strict=True)
    assert not enrollment.is_relative_to(directory.resolve())
    preview = read("final-preview.json")
    job = read("job.json")
    enrolled = parse_json((enrollment / "migration-destination.json").read_bytes())
    assert (
        "sha256:" + sha256(encode(enrolled)).hexdigest()
        == preview["destination-enrollment-digest"]
    )
    proof = verify_observation(
        enrollment, preview, job, directory / "migration-observation.json"
    )
    event = read("Job-audit.json")
    uid, audit = job_audit_observation(event, preview)
    assert (
        encode(proof["audit"]) == encode(audit)
        and uid == proof["jobUid"] == job["metadata"]["uid"]
    )
    assert preview["requestBody"].encode() == (directory / "request.json").read_bytes()
    mount, pod = read("mount.json"), read("pod.json")
    template = job["spec"]["template"]["spec"]
    check_controller(read("Pod-audit.json"), mount, proof, pod, template)
    check_runtime(directory, mount, pod, proof)
    check_database(directory, proof, enrollment, preview)
    expected = read_rows((directory / "expected.json").read_bytes())
    assert "sha256:" + sha256(encode(expected)).hexdigest() == preview["ledger-digest"]
    rows = attribute_recorded_effect(proof, preview, job, enrolled)
    assert [{k: row[k] for k in ("version", "sha256")} for row in rows] == expected
    if admission is not None:
        from preparation.migration_guard import accepted

        accepted(preview, admission, event, job, proof)
    check_altered_evidence(proof, preview, job, enrolled)


def check_altered_evidence(proof, preview, job, enrolled):
    for field in ("peer", "transaction", "commit"):
        changed = deepcopy(proof)
        if field == "peer":
            changed["connection"]["sourcePort"] += 1
        elif field == "commit":
            changed["after"]["transaction"]["status"] = None
        else:
            changed["rows"][0]["xmin"] += 1
        with pytest.raises(AttributionRefused):
            attribute_recorded_effect(changed, preview, job, enrolled)


def read_rows(raw):
    # Use the same duplicate-key and non-finite number checks as signed evidence.
    wrapped = parse_json(b'{"rows":' + raw + b"}")
    assert set(wrapped) == {"rows"} and isinstance(wrapped["rows"], list)
    return wrapped["rows"]


def check_database(directory, proof, enrollment, preview):
    raw = (directory / "post-readback").read_text().strip()
    _, end = json.JSONDecoder().raw_decode(raw)
    commit = parse_json((directory / "commit.json").read_bytes())
    with (directory / "postgres.jsonl").open("rb") as stream:
        # Derive the session from the captured peer before comparing signed claims.
        logs = [parse_json(line) for line in stream]
    record = dict(
        destination=proof["destination"],
        connection=proof["connection"],
        before=parse_json((directory / "before.json").read_bytes()),
        after=parse_json(raw[:end].encode()),
        rows=read_rows(raw[end:].encode()),
        commit={key: commit[key] for key in ("xid", "status")},
        logs=logs,
    )
    fragment = review_capture(record, enrollment, preview)
    assert encode(fragment) == encode({key: proof[key] for key in fragment})


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "rival",
        "unsigned",
        "changed",
        "foreign-key",
        "wrong-job-uid",
        "job-audit",
        "ca",
        "image",
        "status-name",
        "changed-time",
        "pod",
        "audit",
        "scope",
        "job",
        "destination",
        "ledger",
        "log",
    ],
)
def test_signed_replay(tmp_path, monkeypatch, fault):
    root = tmp_path / "capture"
    root.mkdir()
    enrollment = tmp_path / "enrollment"
    enrollment.mkdir()
    api, key = native_capture(root, enrollment, rival=fault == "rival")
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    if fault == "none":
        replay(root)
        monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(root))
        with pytest.raises(AssertionError):
            replay(root)
    else:
        corrupt_capture(root, fault, key)
        with pytest.raises((ValueError, AssertionError)):
            replay(root)
    assert not api.requests and api.effects() == 1


@pytest.mark.parametrize(
    "section, change",
    [
        ("before", {"schemaOid": 42}),
        ("after", {"transaction": None}),
        ("execute", {"txid": None}),
        ("before", {"xmax": "402"}),
        ("before", {"xmax": "0371"}),
        ("after", {"xmax": "401"}),
        ("after", {"xmax": str(371 + 2**32)}),
        ("after", {"xmax": str(2**64)}),
        ("transaction", {"status": "aborted"}),
        ("transaction", {"xid": 401}),
        ("transaction", {"xid": str(401 + 2**32)}),
        ("execute", {"txid": 401.0}),
        ("execute", {"txid": 400}),
    ],
)
def test_signed_transaction_conflict(tmp_path, section, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    parent = result["after"] if section == "transaction" else result
    parent[section].update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="transaction|INSERT"):
        verify_observation(enrollment, preview, job, path)


def test_signed_transaction_across_wraparound(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["before"]["xmax"] = str(2**32 - 1)
    result["after"]["transaction"]["xid"] = str(2**32 + 401)
    result["after"]["xmax"] = str(2**32 + 402)
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result


@pytest.mark.parametrize(
    "conflict", ["same-socket", "same-session", "same-transaction", "unrelated"]
)
def test_replay_checks_complete_server_log(tmp_path, monkeypatch, conflict):
    root, enrollment = tmp_path / "capture", tmp_path / "enrollment"
    root.mkdir()
    enrollment.mkdir()
    api, _ = native_capture(root, enrollment)
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    extra = dict(api.inserts[0], session_id="abc.2", remote_port=45126, txid=403)
    if conflict == "same-socket":
        extra["remote_port"] = api.inserts[0]["remote_port"]
    if conflict == "same-session":
        extra["session_id"] = api.inserts[0]["session_id"]
    if conflict == "same-transaction":
        extra["txid"] = api.inserts[0]["txid"]
    with (root / "postgres.jsonl").open("ab") as logs:
        logs.write(encode(extra, Encoding.COMPACT_ASCII) + b"\n")
    if conflict == "unrelated":
        replay(root)
    else:
        with pytest.raises(ValueError, match="session|socket|transaction"):
            replay(root)
    assert not api.requests and api.effects() == 1


@pytest.mark.parametrize(
    "section, change",
    [
        ("authorized", {"session_id": "abc.2"}),
        ("execute", {"line_num": 1}),
        ("authorized", {"line_num": True}),
        ("execute", {"remote_host": "10.244.0.23"}),
        ("authorized", {"remote_host": "non-numeric"}),
        ("execute", {"timestamp": "9999-12-31 23:59:59.999 UTC"}),
        ("authorized", {"remote_port": 41512.0}),
        ("execute", {"remote_port": 41513}),
        ("authorized", {"user": "another"}),
        ("execute", {"dbname": "other"}),
        ("execute", {"error_severity": "ERROR"}),
        (
            "authorized",
            {
                "message": "connection authorized: user=perfeng_migration database=perfeng"
            },
        ),
        ("execute", {"message": "COMMIT"}),
        ("execute", {"timestamp": "2026-01-01 00:00:02.001"}),
        ("authorized", {"timestamp": "2026-01-01 00:00:02.002 UTC"}),
        ("before", {"observedAt": "2026-01-01T00:00:01.100Z"}),
        ("after", {"observedAt": "2026-01-01T00:00:02.001999Z"}),
    ],
)
def test_signed_session_conflict(tmp_path, section, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result[section].update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="PostgreSQL|completed ledger INSERT"):
        verify_observation(enrollment, preview, job, path)


def test_signed_session_same_millisecond(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["authorized"]["timestamp"] = result["execute"]["timestamp"]
    result["rows"][0]["applied_at"] = "2026-01-01T00:00:02.001999Z"
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result
    result["rows"][0]["applied_at"] = "2026-01-01T00:00:02.002000Z"
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="migration ledger differs"):
        verify_observation(enrollment, preview, job, path)


@pytest.mark.parametrize(
    "case",
    [
        "other-port",
        "other-server",
        "other-destination-port",
        "reply",
        "other-interface",
        "other-source",
        "other-link",
        "reset",
        "reversed",
        "duplicate",
        "malformed",
        "reverse-reset",
        "partial-flow",
        "unrelated",
    ],
)
def test_replay_checks_complete_network_capture(tmp_path, monkeypatch, case):
    root, enrollment = tmp_path / "capture", tmp_path / "enrollment"
    root.mkdir()
    enrollment.mkdir()
    api, _ = native_capture(root, enrollment)
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    alter_network(root, case)
    if case in {"unrelated", "reply"}:
        replay(root)
    else:
        with pytest.raises(AssertionError):
            replay(root)
    assert not api.requests and api.effects() == 1


@pytest.mark.parametrize(
    "change",
    [
        {"attempt": "replayed"},
        {"requestDigest": "sha256:" + "0" * 64},
        {"username": "system:serviceaccount:perf-platform:another"},
        {"creatorUid": "different-principal"},
        {"impersonatedUser": {"username": "rival"}},
        {"auditID": ""},
        {"stageTimestamp": None},
        {"requestReceivedTimestamp": "2025-12-31T23:59:59"},
        {"stage": "RequestReceived"},
        {"verb": "patch"},
        {"code": 201.0},
        {"code": 409},
        {"requestURI": "/apis/batch/v1/namespaces/other/jobs"},
        {"requestURI": "/apis/batch/v1/namespaces/perf-platform/jobs?dryRun=All"},
        {"requestReceivedTimestamp": "2025-12-31T23:59:58Z"},
        {"stageTimestamp": "2025-12-31T23:59:59.599Z"},
        {
            "requestReceivedTimestamp": "2026-01-01T00:00:01Z",
            "stageTimestamp": "2026-01-01T00:00:02Z",
        },
    ],
)
def test_signed_job_audit_conflict(tmp_path, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["audit"].update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="original Job audit"):
        verify_observation(enrollment, preview, job, path)


def test_signed_job_audit_during_start_second(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    audit = result["audit"]
    audit.update(
        requestURI=audit["requestURI"] + "?timeout=20s",
        requestReceivedTimestamp="2026-01-01T00:00:00.100Z",
        stageTimestamp="2026-01-01T00:00:00.200Z",
    )
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result


@pytest.mark.parametrize("record", ["Pod-audit", "pod"])
@pytest.mark.parametrize(
    "change",
    [
        "image",
        "name",
        "command",
        "args",
        "missing-spec",
        "extra-container",
        "writable-mount",
        "numeric-read-only",
        "redirected-mount",
        "other-configmap",
        "other-key",
        "initContainers",
        "ephemeralContainers",
        "hostNetwork",
    ],
)
def test_replay_checks_pod_execution(tmp_path, monkeypatch, record, change):
    root, enrollment = tmp_path / "capture", tmp_path / "enrollment"
    root.mkdir()
    enrollment.mkdir()
    api, _ = native_capture(root, enrollment)
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    alter_pod(root, record, change)
    with pytest.raises(AssertionError):
        replay(root)
    assert not api.requests and api.effects() == 1


@pytest.mark.parametrize(
    "section, change",
    [
        ("pod", {"uid": ""}),
        ("pod", {"namespace": "other"}),
        ("pod", {"controller": None}),
        ("pod", {"createAudit": None}),
        ("controller", {"uid": "another-job"}),
        ("controller", {"name": "another-job"}),
        ("controller", {"controller": 1}),
        ("controller", {"blockOwnerDeletion": False}),
        ("createAudit", {"creatorUid": "different-controller"}),
        ("createAudit", {"username": "rival"}),
        ("createAudit", {"impersonatedUser": {"uid": "other"}}),
        ("createAudit", {"responseUid": "replacement"}),
        ("createAudit", {"responseKind": "Job"}),
        ("createAudit", {"code": 201.0}),
        ("createAudit", {"stage": "ResponseStarted"}),
        ("createAudit", {"level": "Metadata"}),
        ("createAudit", {"verb": "patch"}),
        (
            "createAudit",
            {"requestURI": "/api/v1/namespaces/perf-platform/pods?dryRun=All"},
        ),
        ("createAudit", {"requestReceivedTimestamp": "2025-12-31T23:59:58Z"}),
        ("createAudit", {"stageTimestamp": "2026-01-01T00:00:00.500Z"}),
        ("createAudit", {"stageTimestamp": "2026-01-01T00:00:30Z"}),
        ("createAudit", {"stageTimestamp": "2026-01-01T00:00:00.700"}),
        ("createAudit", {"unexpected": True}),
    ],
)
def test_signed_pod_conflict(tmp_path, section, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    pod = result["pod"]
    target = pod if section == "pod" else pod[section]
    target.update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="original Job Pod"):
        verify_observation(enrollment, preview, job, path)


def test_signed_pod_requires_separate_audit(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["pod"]["createAudit"]["auditID"] = result["audit"]["auditID"]
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="original Job Pod"):
        verify_observation(enrollment, preview, job, path)


def test_signed_pod_before_job_acknowledgement(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["audit"]["stageTimestamp"] = "2026-01-01T00:00:00.800Z"
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result

    del result["pod"]["createAudit"]["impersonatedUser"]
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="original Job Pod create audit"):
        verify_observation(enrollment, preview, job, path)


MIGRATE = (
    "migrate 123 [0] 0.925: sched:sched_process_exec: filename=/usr/local/bin/migrate "
)
OTHER = "sh 123 [1] 0.926: sched:sched_process_exec: filename=/bin/sh "


@pytest.mark.parametrize(
    "trace, accepted",
    [
        pytest.param(MIGRATE + "pid=123 old_pid=123", True, id="native-fields"),
        pytest.param(
            MIGRATE + "\n" + OTHER.replace("123", "456"), True, id="unrelated"
        ),
        pytest.param(
            OTHER.replace("0.926", "0.920") + "\n" + MIGRATE, False, id="prior-exec"
        ),
        pytest.param(
            MIGRATE + "\n" + MIGRATE.replace("123", "456"), False, id="another-migrator"
        ),
        pytest.param(
            MIGRATE.replace("/usr/local/bin/migrate", "/bin/sh"),
            False,
            id="wrong-executable",
        ),
        pytest.param(MIGRATE + "pid=123", False, id="partial-pid-fields"),
        pytest.param(MIGRATE + "\n" + OTHER, False, id="later-exec"),
        pytest.param(MIGRATE + "\n" + MIGRATE, False, id="duplicate"),
        pytest.param(MIGRATE.replace("123", "456"), False, id="wrong-pid"),
        pytest.param(MIGRATE.replace("0.925", "0.926"), False, id="wrong-start"),
        pytest.param(MIGRATE + "pid=456 old_pid=123", False, id="pid-conflict"),
        pytest.param(MIGRATE + "pid=123 old_pid=456", False, id="old-pid-conflict"),
        pytest.param(
            MIGRATE + "\n" + OTHER.replace("123", "456") + "pid=456 old_pid=123",
            False,
            id="pid-reuse",
        ),
        pytest.param(MIGRATE + "truncated", False, id="unknown-fields"),
        pytest.param(MIGRATE + "\nLOST 2 events", False, id="lost-events"),
        pytest.param(MIGRATE + "\nsh 123 [0]", False, id="partial"),
        pytest.param("", False, id="missing"),
    ],
)
def test_replay_checks_complete_exec_capture(tmp_path, monkeypatch, trace, accepted):
    root, enrollment = tmp_path / "capture", tmp_path / "enrollment"
    root.mkdir()
    enrollment.mkdir()
    api, _ = native_capture(root, enrollment)
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    (root / "exec.txt").write_text(trace)
    if accepted:
        replay(root)
    else:
        with pytest.raises(AssertionError, match="execution"):
            replay(root)
    assert not api.requests and api.effects() == 1


@pytest.mark.parametrize(
    "field, value",
    [
        ("path", "/etc/perfeng/postgres-trust/other.pem"),
        ("observedAt", "2026-01-01T00:00:00.900001Z"),
        ("unchangedThrough", "2026-01-01T00:00:02.999999Z"),
        ("time", 1767225600000000000.0),
        ("monotonic", False),
        ("path", None),
        ("observedAt", None),
        ("unchangedThrough", None),
    ],
)
def test_replay_checks_independent_mount(tmp_path, monkeypatch, field, value):
    root, enrollment = tmp_path / "capture", tmp_path / "enrollment"
    root.mkdir()
    enrollment.mkdir()
    api, _ = native_capture(root, enrollment)
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    path = root / "mount.json"
    mount = parse_json(path.read_bytes())
    if value is None:
        del mount[field]
    else:
        mount[field] = value
    path.write_bytes(encode(mount))
    with pytest.raises(AssertionError, match="CA mount"):
        replay(root)
    assert not api.requests and api.effects() == 1


@pytest.mark.parametrize("phase", ["before", "after"])
@pytest.mark.parametrize(
    "change",
    [
        {"databaseOid": 1},
        {"databaseOid": 16413.0},
        {"systemIdentifier": "7590053841817606306"},
        {"db": "other"},
        {"serverAddress": "10.0.0.7"},
        {"serverAddress": "10.0.0.6/24"},
        {"ssl": 1},
        {"ssl": False},
        {"readOnly": "off"},
    ],
)
def test_signed_snapshot_identity(tmp_path, phase, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result[phase].update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="snapshot differs from enrolled PostgreSQL"):
        verify_observation(enrollment, preview, job, path)


def test_signed_snapshot_missing_identity(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    del result["before"]["systemIdentifier"]
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="pre-run snapshot differs"):
        verify_observation(enrollment, preview, job, path)


def test_signed_snapshot_host_prefix(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["after"]["serverAddress"] = "10.0.0.6/32"
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result


@pytest.mark.parametrize(
    "filename, original, shifted",
    [
        ("tcp.txt", "1767225601", "1767225601.000000100"),
        ("tcp.txt", "1767225603", "1767225602.999999999"),
        ("exec.txt", "0.925", "0.925000001"),
    ],
)
def test_replay_capture_precision(tmp_path, monkeypatch, filename, original, shifted):
    root, enrollment = tmp_path / "capture", tmp_path / "enrollment"
    root.mkdir()
    enrollment.mkdir()
    api, _ = native_capture(root, enrollment)
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    path = root / filename
    path.write_text(path.read_text().replace(original, shifted))
    with pytest.raises(AssertionError, match="precision"):
        replay(root)
    assert not api.requests and api.effects() == 1


def test_replay_exact_capture_microseconds(tmp_path, monkeypatch):
    root, enrollment = tmp_path / "capture", tmp_path / "enrollment"
    root.mkdir()
    enrollment.mkdir()
    api, key = native_capture(root, enrollment)
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    # The execution clock is one nanosecond ahead. Apply the offset before
    # checking whether the signed UTC start can represent the result.
    mount = root / "mount.json"
    mount.write_bytes(encode(dict(parse_json(mount.read_bytes()), monotonic=1)))
    (root / "exec.txt").write_text(MIGRATE.replace("0.925", "0.925000001"))
    path = root / "tcp.txt"
    path.write_text(
        path.read_text()
        .replace("1767225601 ", "1767225601.000001000 ")
        .replace("1767225603 ", "1767225602.999999000 ")
    )
    signed = root / "migration-observation.json"
    result = parse_json(signed.read_bytes())["result"]
    result["connection"].update(
        openedAt="2026-01-01T00:00:01.000001+00:00",
        closedAt="2026-01-01T00:00:02.999999+00:00",
    )
    preview = parse_json((root / "final-preview.json").read_bytes())
    sign_database_observation(signed, preview, result, key)
    replay(root)
    assert not api.requests and api.effects() == 1
