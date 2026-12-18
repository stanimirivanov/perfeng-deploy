"""Independent snapshots and server logs must agree before Database signs."""

import json
from hashlib import sha256

import pytest
from handoff.canonical_json import encode
from qualification.e3 import run

from activation.stage import enroll_keys, scope_uri
from cryptography.hazmat.primitives.asymmetric import ec
from inputs.observer import UID
from installer.reader import IMAGE
from preparation.wire import DB, sign_ledger
from .release import migration_release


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
    preview = setup_review(tmp_path, rows, fault)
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


def setup_review(directory, rows, fault):
    key = ec.generate_private_key(ec.SECP256R1())
    enroll_keys(
        directory, [({"evidenceJWT": {"iss": scope_uri([UID, "Database"])}}, key)]
    )
    descriptor = "sha256:" + "e" * 64
    sign_ledger(
        directory,
        descriptor,
        key,
        rows,
        foreign=fault == "foreign",
    )
    destination = dict(
        schemaVersion=2, targetUid=UID, jobControllerUid="controller", destination=DB
    )
    (directory / "migration-destination.json").write_bytes(encode(destination))
    job = migration_release(image=IMAGE).native[-1].manifest
    scope = {
        "target-uid": UID,
        "descriptor": descriptor,
        "stage": "preparation",
        "attempt": "initial",
        "approval-policy": "sha256:" + "a" * 64,
        "member-digest": "sha256:" + sha256(encode(job)).hexdigest(),
        "ledger-digest": "sha256:" + sha256(encode(rows)).hexdigest(),
        "destination-enrollment-digest": "sha256:"
        + sha256(encode(destination)).hexdigest(),
    }
    metadata = job["metadata"]
    metadata["name"] = metadata.pop("generateName").removesuffix("-")
    metadata["ownerReferences"] = [
        dict(
            apiVersion="v1",
            kind="ServiceAccount",
            name="checkout-migration-creator",
            uid="other" if fault == "writer" else "writer-uid",
        )
    ]
    metadata["annotations"].update({"perfeng.io/" + k: v for k, v in scope.items()})
    if fault == "scope":
        metadata["annotations"]["perfeng.io/attempt"] = "replacement"
    body = (json.dumps(job, sort_keys=True, separators=(",", ":")) + "\n").encode()
    preview = dict(
        scope,
        job=metadata["name"],
        namespace=metadata["namespace"],
        requestBody=body.decode(),
        requestDigest="sha256:" + sha256(body).hexdigest(),
    )
    if fault == "tampered":
        preview["requestBody"] += " "
    if fault == "wrong-ledger":
        preview["ledger-digest"] = "sha256:" + "0" * 64
    path = directory / "preview"
    path.write_bytes(encode(preview))
    return path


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
