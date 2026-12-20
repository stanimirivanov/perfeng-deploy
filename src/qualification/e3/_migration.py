"""Prepare the private database portion of an observation, without signing it."""

from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
import re

from handoff.canonical_json import encode
from handoff.installer.migration import verify_preview
from ._scope import Document, Hold, need


def _snapshot(snapshot: Document, destination: Document) -> None:
    server = ip_address(destination["serverAddress"])
    need(
        snapshot["systemIdentifier"] == destination["systemIdentifier"]
        and type(snapshot.get("databaseOid")) is int
        and snapshot["databaseOid"] == destination["databaseOid"]
        and snapshot.get("serverAddress")
        in (str(server), f"{server}/{server.max_prefixlen}")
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


def _log_time(entry: Document) -> datetime:
    diagnostic = "Check the original UTC PostgreSQL log time with millisecond precision"
    value = entry.get("timestamp")
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} UTC",
        value,
    ):
        raise Hold(diagnostic)
    try:
        return datetime.fromisoformat(value.removesuffix(" UTC") + "+00:00")
    except ValueError as exc:
        raise Hold(diagnostic) from exc


def _capture_time(value: str) -> datetime:
    # fromisoformat silently discards digits beyond microseconds.
    need(
        not re.search(r"[.,][0-9]{6}0*[1-9]", value),
        "Recover original capture times at microsecond precision without rounding",
    )
    return datetime.fromisoformat(value)


def _window(record: Document, entries: list[Document]) -> None:
    connection = record["connection"]
    opened = _capture_time(connection["openedAt"])
    closed = _capture_time(connection["closedAt"])
    times = [_log_time(entry) for entry in entries]
    # Server log times identify milliseconds. Socket times can narrow either edge.
    insert_end = times[-1] + timedelta(milliseconds=1)
    # The snapshots enclose the socket, so this also bounds every row by both snapshots.
    lower = max(opened, times[0])
    upper = min(closed, insert_end)
    need(
        connection["sourceAddress"] == str(ip_address(connection["sourceAddress"]))
        and _capture_time(record["before"]["observedAt"]) <= opened < closed
        and max(closed, insert_end) <= _capture_time(record["after"]["observedAt"])
        and times == sorted(times)
        and opened < times[0] + timedelta(milliseconds=1)
        and times[-1] < closed
        and all(
            lower <= _capture_time(row["applied_at"]) < upper for row in record["rows"]
        ),
        "Check the observed Pod socket and PostgreSQL capture interval",
    )


_INSERT = re.compile(
    r"duration: [0-9]+\.[0-9]{3} ms  execute (?:[a-zA-Z0-9_]+|<unnamed>): "
    r"INSERT INTO perfeng_control\.schema_migrations\(version,sha256\) VALUES \(\$1,\$2\)"
)


def _socket_logs(record: Document, destination: Document, xid: int) -> list[Document]:
    """Require one backend for the Pod socket across the complete capture."""
    connection = record["connection"]
    logs: list[Document] = record["logs"]
    peer = [
        entry
        for entry in logs
        if entry.get("remote_host") == connection["sourceAddress"]
        and type(entry.get("remote_port")) is int
        and entry["remote_port"] == connection["sourcePort"]
    ]
    sessions = {entry.get("session_id") for entry in peer}
    need(
        len(sessions) == 1 and None not in sessions,
        "Missing or competing socket session",
    )
    session = sessions.pop()
    need(
        all(
            entry.get("session_id") == session
            for entry in logs
            if entry.get("txid") == xid and _INSERT.fullmatch(entry.get("message", ""))
        ),
        "Competing session for the ledger transaction",
    )
    need(
        sum(entry.get("session_id") == session for entry in logs) == len(peer),
        "PostgreSQL session changed socket",
    )
    # Pre-authentication records may lack user and database fields.
    need(
        all(
            entry.get("user", "perfeng_migration") == "perfeng_migration"
            and entry.get("dbname", destination["database"]) == destination["database"]
            for entry in peer
        ),
        "PostgreSQL session changed role or database",
    )
    return peer


def _session(
    record: Document, destination: Document, xid: int
) -> tuple[Document, Document]:
    connection = record["connection"]
    pod_uid = connection.get("podUid")
    need(
        isinstance(pod_uid, str) and re.fullmatch(r"[a-z0-9-]{1,128}", pod_uid),
        "Check the original Pod UID in the recorded database socket",
    )
    need(
        connection["destinationAddress"] == destination["serverAddress"]
        and type(connection["destinationPort"]) is int
        and connection["destinationPort"] == destination["tlsPort"]
        and type(connection["sourcePort"]) is int
        and 0 < connection["sourcePort"] < 65536,
        "Database socket differs from enrollment",
    )
    logs = _socket_logs(record, destination, xid)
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
    inserts = [entry for entry in logs if _INSERT.fullmatch(entry["message"])]
    need(
        len(inserts) == len(record["rows"])
        and logs.index(login) < logs.index(inserts[0]),
        "Missing or out-of-order migration session records",
    )
    entries = [login, *inserts]
    lines = [entry["line_num"] for entry in entries]
    need(
        re.fullmatch(r"[0-9a-f]{1,16}\.[0-9a-f]{1,8}", login["session_id"])
        and all(type(line) is int and line > 0 for line in lines)
        and lines == sorted(set(lines))
        and all(
            entry["user"] == "perfeng_migration"
            and entry["dbname"] == destination["database"]
            and entry["error_severity"] == "LOG"
            for entry in entries
        )
        and all(
            type(entry["txid"]) is int and entry["txid"] == xid for entry in inserts
        ),
        "Missing or competing migration session",
    )
    _window(record, entries)
    return login, inserts[-1]


def review_capture(record: Document, enrollment: Path, report: Document) -> Document:
    """Compare two DBA snapshots, every INSERT and every observed row."""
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
