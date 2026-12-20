"""Independent snapshots and server logs must agree before Database signs."""

import json
from hashlib import sha256

import pytest
from handoff.canonical_json import encode
from handoff.installer.migration import verify_observation
from migration_ledger_model import job_audit_observation
from migration_wire import POD_UID, WRITER, job_create_event, stored_job
from qualification.e3 import run
from .evidence import recorded_mount, recorded_pod, sign_database_observation

from preparation.wire import DB
from .migration_capture import setup_review


def observation():
    snapshot = dict(
        systemIdentifier=DB["systemIdentifier"],
        databaseOid=DB["databaseOid"],
        serverAddress=DB["serverAddress"],
        db=DB["database"],
        ssl=True,
        readOnly="on",
    )
    session = dict(
        remote_host="10.1.1.1",
        remote_port=51342,
        session_id="abc.1",
        error_severity="LOG",
        dbname=DB["database"],
        user="perfeng_migration",
    )
    rows = [
        dict(version=f"{i:04}.sql", sha256=sha256(bytes([i])).hexdigest())
        for i in range(30)
    ]
    return dict(
        destination=DB,
        connection=dict(
            podUid=POD_UID,
            openedAt="2026-01-01T09:59:58Z",
            closedAt="2026-01-01T10:00:02Z",
            sourceAddress=session["remote_host"],
            sourcePort=session["remote_port"],
            destinationAddress=DB["serverAddress"],
            destinationPort=DB["tlsPort"],
        ),
        before=dict(
            **snapshot, schemaOid=None, xmax="17", observedAt="2026-01-01T09:59:57Z"
        ),
        after=dict(**snapshot, xmax="25", observedAt="2026-01-01T10:00:03Z"),
        commit=dict(status="committed", xid="22"),
        rows=[dict(**row, xmin=22, applied_at="2026-01-01T10:00:00Z") for row in rows],
        logs=[
            dict(
                **session,
                line_num=1,
                timestamp="2026-01-01 09:59:59.000 UTC",
                message="connection authorized: user=perfeng_migration database=perfeng SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256)",
            ),
            *[
                dict(
                    **session,
                    txid=22,
                    line_num=i,
                    timestamp="2026-01-01 10:00:01.000 UTC",
                    message="duration: 0.100 ms  execute stmt: INSERT INTO perfeng_control.schema_migrations(version,sha256) VALUES ($1,$2)",
                )
                for i, _ in enumerate(rows, 2)
            ],
        ],
    ), rows


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "foreign",
        "scope",
        "tampered",
        "writer",
        "wrong-ledger",
        "wrong-destination",
        "wrong-port",
        "duplicate-log",
        "invalid-xid",
        "invalid-insert",
        "missing-time",
        "peer",
        "closed",
        "stale",
        "database",
        "noop",
        "xmin",
        "checksum",
        "partial",
        "commit",
        "session",
        "reused-peer",
        "changed-peer",
        "changed-role",
        "foreign-insert",
        "early-row",
        "late-row",
        "late-login",
    ],
)
def test_observation(tmp_path, capsys, fault):
    record, rows = observation()
    preview, key = setup_review(tmp_path, rows, fault)
    change(record, fault)
    if fault == "none":
        # The server can log the peer before it knows the user or database.
        peer = {
            k: record["logs"][0][k]
            for k in ("remote_host", "remote_port", "session_id")
        }
        record["logs"].insert(0, dict(peer, message="connection received"))
        record["rows"][-1]["applied_at"] = "2026-01-01T10:00:01.000999Z"
    status, captured = prepare_capture(tmp_path, capsys, record, preview)
    output = captured.out
    if fault != "none":
        assert status == 1 and not output
        return
    assert status == 0, captured.err
    proof = json.loads(output)
    assert proof["rows"] == record["rows"]
    assert proof["execute"] == record["logs"][-1]
    assert proof["after"]["transaction"] == record["commit"]
    assert "jwt" not in proof

    verify_signed_fragment(tmp_path, preview, proof, key)


def verify_signed_fragment(
    tmp_path, preview, proof, key, *, completed_at="2026-01-01T10:00:03Z"
):
    # Database signs the reviewed fragment separately. Verify all 30 rows
    # against the same preview used by the producer, without granting credit.
    report = json.loads(preview.read_bytes())
    request = json.loads(report["requestBody"])
    job = stored_job(request)
    event = job_create_event(request, job, WRITER)
    event.update(
        requestReceivedTimestamp="2026-01-01T09:59:57.100Z",
        stageTimestamp="2026-01-01T09:59:57.200Z",
    )
    uid, audit = job_audit_observation(event, report)
    job["status"].update(startTime="2026-01-01T09:59:57Z", completionTime=completed_at)
    signed = tmp_path / "signed"
    pod = recorded_pod(uid, "controller")
    pod["ip"] = proof["authorized"]["remote_host"]
    pod["createAudit"].update(
        requestReceivedTimestamp="2026-01-01T09:59:57.600Z",
        stageTimestamp="2026-01-01T09:59:57.700Z",
    )
    mount = recorded_mount(DB["tlsCaDigest"])
    mount.update(
        observedAt="2026-01-01T09:59:57.900Z",
        containerStartedAt="2026-01-01T09:59:57.925Z",
        unchangedThrough="2026-01-01T09:59:59.001Z",
    )
    result = dict(
        proof, schemaVersion=2, jobUid=uid, audit=audit, pod=pod, mountedCa=mount
    )
    sign_database_observation(signed, report, result, key)
    assert verify_observation(tmp_path, report, job, signed) == result


def change(record, fault):
    if fault == "wrong-destination":
        record["destination"] = dict(DB, databaseOid=13)
    if fault == "wrong-port":
        record["connection"]["destinationPort"] += 1
    if fault == "duplicate-log":
        record["logs"][-1] = record["logs"][-2]
    if fault == "invalid-xid":
        record["commit"]["xid"] = "022"
    if fault == "invalid-insert":
        record["logs"][3]["message"] = "bad  execute " + record["logs"][3]["message"]
    if fault == "missing-time":
        del record["rows"][3]["applied_at"]
    if fault == "stale":
        record["rows"][2]["applied_at"] = "2025-12-01T10:00:00Z"
    change_session(record, fault)


def change_session(record, fault):
    if fault == "closed":
        record["connection"]["closedAt"] = "2026-01-01T10:00:00Z"
    if fault == "peer":
        record["connection"]["sourcePort"] += 1
    if fault == "database":
        record["after"]["databaseOid"] += 1
    if fault == "noop":
        record["logs"] = record["logs"][:1]
    if fault == "xmin":
        record["rows"][3]["xmin"] += 1
    if fault == "checksum":
        record["rows"][3]["sha256"] = "0" * 64
    if fault == "partial":
        record["logs"].pop()
    if fault == "commit":
        record["commit"]["status"] = "aborted"
    change_log(record, fault)


def change_log(record, fault):
    if fault == "changed-role":
        record["logs"].append(dict(record["logs"][-1], user="other"))
    if fault == "early-row":
        record["rows"][0]["applied_at"] = "2026-01-01T09:59:58Z"
    if fault == "late-row":
        record["rows"][-1]["applied_at"] = "2026-01-01T10:00:01.001Z"
    if fault == "late-login":
        record["logs"] = [*record["logs"][1:], record["logs"][0]]
    if fault == "reused-peer":
        record["logs"].append(dict(record["logs"][0], session_id="abc.2", user="other"))
    if fault == "changed-peer":
        record["logs"].append(dict(record["logs"][-1], remote_port=51343))
    if fault == "foreign-insert":
        record["logs"].append(
            dict(record["logs"][-1], remote_port=51343, session_id="abc.2")
        )
    if fault == "session":
        record["logs"][4]["session_id"] = "different"


def prepare_capture(tmp_path, capsys, record, preview):
    path = tmp_path / "capture"
    path.write_bytes(encode(record))
    status = run(["migration-observation", str(path), str(tmp_path), str(preview)])
    return status, capsys.readouterr()


@pytest.mark.parametrize(
    "case",
    ["inside", "before-open", "at-close", "after-close", "early-snapshot", "exact"],
)
def test_producer_socket_window(tmp_path, capsys, case):
    record, rows = observation()
    preview, key = setup_review(tmp_path, rows, "none")
    connection = record["connection"]
    connection.update(
        openedAt="2026-01-01T09:59:59.000500Z",
        closedAt="2026-01-01T10:00:01.000500Z",
    )
    record["rows"][0]["applied_at"] = connection["openedAt"]
    record["rows"][-1]["applied_at"] = "2026-01-01T10:00:01.000499Z"
    record["after"]["observedAt"] = "2026-01-01T10:00:01.001Z"
    if case == "exact":
        connection["openedAt"] = "2026-01-01T10:59:59,000500000+01:00"
        record["rows"][0]["applied_at"] = "2026-01-01T09:59:59.000500000Z"
    elif case == "before-open":
        record["rows"][0]["applied_at"] = "2026-01-01T09:59:59.000499Z"
    elif case == "at-close":
        record["rows"][-1]["applied_at"] = connection["closedAt"]
    elif case == "after-close":
        record["rows"][-1]["applied_at"] = "2026-01-01T10:00:01.000501Z"
    elif case == "early-snapshot":
        record["after"]["observedAt"] = "2026-01-01T10:00:01.000999Z"
    status, captured = prepare_capture(tmp_path, capsys, record, preview)
    if case in ("inside", "exact"):
        assert status == 0, captured.err
        proof = json.loads(captured.out)
        assert proof["connection"] == connection
        assert proof["rows"] == record["rows"]
        # Job completion is recorded to whole seconds. The post-run snapshot
        # follows both the close and Job success within that second.
        verify_signed_fragment(
            tmp_path, preview, proof, key, completed_at="2026-01-01T10:00:01Z"
        )
    else:
        assert status == 1 and not captured.out
        assert "capture interval" in captured.err


@pytest.mark.parametrize(
    "section, field, value",
    [
        ("connection", "openedAt", "2026-01-01T09:59:59.000000100Z"),
        ("connection", "closedAt", "2026-01-01T10:00:02.000000001Z"),
        ("before", "observedAt", "2026-01-01T09:59:57.0000001Z"),
        ("after", "observedAt", "2026-01-01T10:00:03.000000000001Z"),
        ("rows", "applied_at", "2026-01-01T11:00:00,000000001+01:00"),
    ],
)
def test_producer_precision(tmp_path, capsys, section, field, value):
    record, rows = observation()
    preview, _ = setup_review(tmp_path, rows, "none")
    record["rows"][0]["applied_at"] = "2026-01-01T09:59:59Z"
    target = record["rows"][-1] if section == "rows" else record[section]
    target[field] = value
    status, captured = prepare_capture(tmp_path, capsys, record, preview)
    assert status == 1 and not captured.out
    assert "microsecond precision" in captured.err


@pytest.mark.parametrize(
    "index, timestamp",
    [
        (0, "2026-01-01 09:59:59.0 UTC"),
        (15, "2026-01-01 10:00:01.000000 UTC"),
        (-1, "2026-01-01 10:00:01.00 UTC"),
        (1, "2026-1-01 10:00:01.000 UTC"),
        (1, "2026-01-01 10:00:01.000 +00:00"),
        (1, "2026-02-30 10:00:01.000 UTC"),
        (1, None),
    ],
)
def test_producer_log_time(tmp_path, capsys, index, timestamp):
    record, rows = observation()
    preview, _ = setup_review(tmp_path, rows, "none")
    record["logs"][index]["timestamp"] = timestamp
    status, captured = prepare_capture(tmp_path, capsys, record, preview)
    assert status == 1 and not captured.out
    assert "millisecond precision" in captured.err


@pytest.mark.parametrize("phase", ["before", "after"])
@pytest.mark.parametrize(
    "conflict",
    [
        ("databaseOid", 16413, 16413.0),
        ("databaseOid", 1, True),
        ("serverAddress", "10.0.0.6", "10.0.0.6/24"),
        ("serverAddress", "10.0.0.6", "10.0.0.6/32/32"),
        ("serverAddress", "10.0.0.6", "10.0.0.6/"),
        ("serverAddress", "2001:db8::6", "2001:db8::6/64"),
    ],
)
def test_producer_snapshot_identity(tmp_path, capsys, monkeypatch, phase, conflict):
    field, enrolled, observed = conflict
    monkeypatch.setitem(DB, field, enrolled)
    record, rows = observation()
    preview, _ = setup_review(tmp_path, rows, "none")
    record[phase][field] = observed
    status, captured = prepare_capture(tmp_path, capsys, record, preview)
    assert status == 1 and not captured.out
    assert "Database readback differs from enrollment" in captured.err


@pytest.mark.parametrize(
    "server, host", [("10.0.0.6", "10.0.0.6/32"), ("2001:db8::6", "2001:db8::6/128")]
)
def test_producer_snapshot_host_prefix(tmp_path, capsys, monkeypatch, server, host):
    monkeypatch.setitem(DB, "serverAddress", server)
    record, rows = observation()
    preview, key = setup_review(tmp_path, rows, "none")
    record["after"]["serverAddress"] = host
    status, captured = prepare_capture(tmp_path, capsys, record, preview)
    assert status == 0, captured.err
    proof = json.loads(captured.out)
    assert proof["before"]["serverAddress"] == server
    assert proof["after"]["serverAddress"] == host
    verify_signed_fragment(tmp_path, preview, proof, key)


@pytest.mark.parametrize(
    "uid",
    [
        True,
        1,
        None,
        "",
        " ",
        "pod-1 ",
        "Pod-1",
        "pod/1",
        "a" * 129,
        pytest.param(..., id="missing"),
    ],
)
def test_producer_rejects_invalid_pod_uid(tmp_path, capsys, uid):
    record, rows = observation()
    preview, _ = setup_review(tmp_path, rows, "none")
    if uid is ...:
        del record["connection"]["podUid"]
    else:
        record["connection"]["podUid"] = uid
    status, captured = prepare_capture(tmp_path, capsys, record, preview)
    assert status == 1 and not captured.out
    assert "Pod UID" in captured.err


@pytest.mark.parametrize("uid", ["1", "pod-" + "7" * 124])
def test_producer_preserves_foreign_pod_uid(tmp_path, capsys, uid):
    record, rows = observation()
    preview, key = setup_review(tmp_path, rows, "none")
    record["connection"]["podUid"] = uid
    status, captured = prepare_capture(tmp_path, capsys, record, preview)
    assert status == 0, captured.err
    proof = json.loads(captured.out)
    assert proof["connection"]["podUid"] == uid
    # The producer has no Pod audit. The installed verifier checks that join.
    with pytest.raises(ValueError, match="differs from the original Pod"):
        verify_signed_fragment(tmp_path, preview, proof, key)
