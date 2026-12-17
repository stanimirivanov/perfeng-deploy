"""Prepare the private database portion of an observation, without signing it."""

from pathlib import Path
from hashlib import sha256

from handoff.canonical_json import encode, parse_json
from ._scope import Document, need


def _snapshot(snapshot: Document, destination: Document) -> None:
    need(
        snapshot["systemIdentifier"] == destination["systemIdentifier"]
        and snapshot["databaseOid"] == destination["databaseOid"]
        and snapshot["serverAddress"].split("/")[0] == destination["serverAddress"]
        and snapshot["db"] == destination["database"]
        and snapshot["ssl"] is True
        and snapshot["readOnly"] == "on",
        "Database readback differs from enrollment",
    )


def _session(record: Document, database: str, xid: int) -> tuple[Document, Document]:
    connection = record["connection"]
    logs = [
        entry
        for entry in record["logs"]
        if entry.get("remote_host") == connection["sourceAddress"]
        and entry.get("remote_port") == connection["sourcePort"]
        and entry.get("user") == "perfeng_migration"
        and entry.get("dbname") == database
    ]
    (login,) = [
        entry
        for entry in logs
        if entry["message"].startswith("connection authorized:")
        and "SSL enabled" in entry["message"]
    ]
    inserts = [
        entry
        for entry in logs
        if "  execute " in entry["message"]
        and entry["message"].endswith(
            ": INSERT INTO perfeng_control.schema_migrations(version,sha256) VALUES ($1,$2)"
        )
    ]
    need(
        login["session_id"]
        and len(inserts) == len(record["rows"])
        and all(
            entry["session_id"] == login["session_id"] and entry["txid"] == xid
            for entry in inserts
        ),
        "Missing or competing migration session",
    )
    return login, inserts[-1]


def observation(capture: Path, enrollment: Path, ledger: str) -> Document:
    """Compare two DBA snapshots, every INSERT and every observed row."""
    record = parse_json(capture.read_bytes())
    destination = parse_json(enrollment.read_bytes())["destination"]
    before, after, commit = record["before"], record["after"], record["commit"]
    _snapshot(before, destination)
    _snapshot(after, destination)
    full = int(commit["xid"])
    xid = full % (1 << 32)
    need(
        before["schemaOid"] is None
        and commit["status"] == "committed"
        and int(before["xmax"])
        <= full
        < int(after["xmax"])
        < int(before["xmax"]) + (1 << 32)
        and xid >= 3,
        "Original transaction not established",
    )
    rows = record["rows"]
    versions = [dict(version=row["version"], sha256=row["sha256"]) for row in rows]
    need(
        rows
        and all(type(row["xmin"]) is int and row["xmin"] == xid for row in rows)
        and "sha256:" + sha256(encode(versions)).hexdigest() == ledger,
        "Observed transaction or selected ledger differs",
    )
    login, insert = _session(record, destination["database"], xid)
    return dict(
        destination=destination,
        before=before,
        after={**after, "transaction": commit},
        rows=rows,
        authorized=login,
        execute=insert,
        connection=record["connection"],
    )
