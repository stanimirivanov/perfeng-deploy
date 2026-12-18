"""Independent snapshots and server logs must agree before Database signs."""

import json
from hashlib import sha256

import pytest
from handoff.canonical_json import encode
from qualification.e3 import run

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
            podUid="original-pod",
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
    ],
)
def test_observation(tmp_path, capsys, fault):
    record, rows = observation()
    preview, _ = setup_review(tmp_path, rows, fault)
    path = tmp_path / "capture"
    change(record, fault)
    path.write_bytes(encode(record))
    status = run(["migration-observation", str(path), str(tmp_path), str(preview)])
    captured = capsys.readouterr()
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
    if fault == "session":
        record["logs"][4]["session_id"] = "different"
