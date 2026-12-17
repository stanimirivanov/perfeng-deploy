"""Independent snapshots and server logs must agree before Database signs."""

import json
from hashlib import sha256

import pytest
from handoff.canonical_json import encode
from qualification.e3 import run

from .release import DATABASE_DESTINATION as DB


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
        session_id="abc",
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
            sourceAddress=session["remote_host"], sourcePort=session["remote_port"]
        ),
        before=dict(**snapshot, schemaOid=None, xmax="17"),
        after=dict(**snapshot, xmax="25"),
        commit=dict(status="committed", xid="22"),
        rows=[dict(**row, xmin=22) for row in rows],
        logs=[
            dict(
                **session,
                message="connection authorized: user=perfeng_migration database=perfeng SSL enabled (protocol=TLSv1.3)",
            ),
            *[
                dict(
                    **session,
                    txid=22,
                    message="duration: 0.1 ms  execute stmt: INSERT INTO perfeng_control.schema_migrations(version,sha256) VALUES ($1,$2)",
                )
                for _ in rows
            ],
        ],
    ), "sha256:" + sha256(encode(rows)).hexdigest()


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "peer",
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
    record, digest = observation()
    path = tmp_path / "capture"
    change(record, fault)
    path.write_bytes(encode(record))
    enrollment = tmp_path / "destination"
    enrollment.write_bytes(encode(dict(destination=DB)))
    status = run(["migration-observation", str(path), str(enrollment), digest])
    output = capsys.readouterr().out
    if fault != "none":
        assert status == 1 and not output
        return
    assert status == 0
    proof = json.loads(output)
    assert proof["rows"] == record["rows"]
    assert proof["execute"] == record["logs"][-1]
    assert proof["after"]["transaction"] == record["commit"]
    assert "jwt" not in proof


def change(record, fault):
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
