"""Prepare the private database portion of an observation, without signing it."""

from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
import re


from handoff.canonical_json import encode, parse_json
from handoff.installer.migration import verify_preview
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


def _xid(value: str) -> int:
    need(
        re.fullmatch(r"[1-9][0-9]{0,19}", value) and int(value) < 2**64,
        "Invalid full transaction ID",
    )
    return int(value)


def _window(record: Document, entries: list[Document]) -> None:
    connection = record["connection"]
    opened = datetime.fromisoformat(connection["openedAt"])
    closed = datetime.fromisoformat(connection["closedAt"])
    times = [
        datetime.strptime(entry["timestamp"] + "+0000", "%Y-%m-%d %H:%M:%S.%f UTC%z")
        for entry in entries
    ]
    need(
        connection["podUid"]
        and connection["sourceAddress"] == str(ip_address(connection["sourceAddress"]))
        and datetime.fromisoformat(record["before"]["observedAt"]) <= opened < closed
        and closed <= datetime.fromisoformat(record["after"]["observedAt"])
        and times == sorted(times)
        and opened < times[0] + timedelta(milliseconds=1)
        and times[-1] < closed,
        "Check the observed Pod socket and PostgreSQL capture interval",
    )


def _session(
    record: Document, destination: Document, xid: int
) -> tuple[Document, Document]:
    connection = record["connection"]
    need(
        connection["destinationAddress"] == destination["serverAddress"]
        and type(connection["destinationPort"]) is int
        and connection["destinationPort"] == destination["tlsPort"]
        and type(connection["sourcePort"]) is int
        and 0 < connection["sourcePort"] < 65536,
        "Database socket differs from enrollment",
    )
    logs = [
        entry
        for entry in record["logs"]
        if entry.get("remote_host") == connection["sourceAddress"]
        and type(entry.get("remote_port")) is int
        and entry.get("remote_port") == connection["sourcePort"]
        and entry.get("user") == "perfeng_migration"
        and entry.get("dbname") == destination["database"]
    ]
    (login,) = [
        entry
        for entry in logs
        if re.fullmatch(
            r"connection authorized: user=perfeng_migration database=perfeng"
            r"(?: application_name=perfeng-checkout-439-migration)?"
            r" SSL enabled \(protocol=TLSv1\.[23], cipher=[A-Z0-9_-]+, bits=[0-9]+\)",
            entry["message"],
        )
    ]
    inserts = [
        entry
        for entry in logs
        if re.fullmatch(
            r"duration: [0-9]+\.[0-9]{3} ms  execute (?:[a-zA-Z0-9_]+|<unnamed>): "
            r"INSERT INTO perfeng_control\.schema_migrations\(version,sha256\) VALUES \(\$1,\$2\)",
            entry["message"],
        )
    ]
    lines = [entry["line_num"] for entry in [login, *inserts]]
    need(
        re.fullmatch(r"[0-9a-f]{1,16}\.[0-9a-f]{1,8}", login["session_id"])
        and all(type(line) is int and line > 0 for line in lines)
        and lines == sorted(set(lines))
        and login["error_severity"] == "LOG"
        and len(inserts) == len(record["rows"])
        and all(
            entry["session_id"] == login["session_id"]
            and entry["error_severity"] == "LOG"
            and type(entry["txid"]) is int
            and entry["txid"] == xid
            for entry in inserts
        ),
        "Missing or competing migration session",
    )
    _window(record, [login, *inserts])
    return login, inserts[-1]


def observation(capture: Path, enrollment: Path, preview: Path) -> Document:
    """Compare two DBA snapshots, every INSERT and every observed row."""
    record = parse_json(capture.read_bytes())
    report = parse_json(preview.read_bytes())
    destination = verify_preview(enrollment, report)
    need(
        encode(record["destination"]) == encode(destination),
        "Captured database differs from enrollment",
    )
    before, after, commit = record["before"], record["after"], record["commit"]
    _snapshot(before, destination)
    _snapshot(after, destination)
    lower = _xid(before["xmax"])
    full = _xid(commit["xid"])
    xid = full % (1 << 32)
    need(
        before["schemaOid"] is None
        and commit["status"] == "committed"
        and lower <= full < _xid(after["xmax"]) < lower + (1 << 32)
        and xid >= 3,
        "Original transaction not established",
    )
    rows = record["rows"]
    versions = [dict(version=row["version"], sha256=row["sha256"]) for row in rows]
    need(
        rows
        and all(
            set(row) == {"version", "sha256", "xmin", "applied_at"}
            and type(row["xmin"]) is int
            and row["xmin"] == xid
            and datetime.fromisoformat(record["before"]["observedAt"])
            <= datetime.fromisoformat(row["applied_at"])
            <= datetime.fromisoformat(record["after"]["observedAt"])
            for row in rows
        )
        and "sha256:" + sha256(encode(versions)).hexdigest() == report["ledger-digest"],
        "Observed transaction or selected ledger differs",
    )
    login, insert = _session(record, destination, xid)
    return dict(
        destination=destination,
        before=before,
        after={**after, "transaction": commit},
        rows=rows,
        authorized=login,
        execute=insert,
        connection=record["connection"],
    )
