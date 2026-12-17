"""Verify the independently observed Secret and continuous single-server audit."""

from argparse import Namespace
from base64 import b64encode
from collections import defaultdict
from pathlib import Path
import sys

from handoff.canonical_json import encode, parse_json
from ._delivery import delivery
from ._scope import Document, need, server_scope

MUTATIONS = {"create", "patch", "update", "delete", "deletecollection"}


def claim_seal(events: list[Document], actor_uid: str) -> str:
    """Require the only successful claim mutations to be its creation and seal."""
    changes = [
        e
        for e in events
        if e["objectRef"]["resource"] == "configmaps"
        and e["stage"] == "ResponseComplete"
        and (
            e["objectRef"].get("name") == "e3-server-dispatch"
            or e["verb"] == "deletecollection"
        )
        and 200 <= e["responseStatus"]["code"] < 300
    ]
    need(
        [(e["verb"], e["responseStatus"]["code"]) for e in changes]
        == [("create", 201), ("patch", 200)]
        and changes[1]["user"]["uid"] == actor_uid,
        "missing or foreign claim seal",
    )
    return str(changes[1]["stageTimestamp"])


def original_create(events: list[Document]) -> Document:
    """Pair every Secret mutation and identify the sole successful create."""
    groups: dict[str, list[Document]] = defaultdict(list)
    for event in events:
        if event["objectRef"]["resource"] == "secrets" and event["verb"] in MUTATIONS:
            groups[event["auditID"]].append(event)
    accepted = []
    for pair in groups.values():
        need(
            [e["stage"] for e in pair] == ["RequestReceived", "ResponseComplete"]
            and pair[0]["user"]["uid"] == pair[1]["user"]["uid"],
            "incomplete mutation audit",
        )
        end = pair[1]
        code = end["responseStatus"]["code"]
        need(code in (201, 403, 409, 422), "unresolved mutation")
        if code == 201:
            accepted.append(end)
    need(len(accepted) == 1, "original create is ambiguous")
    return accepted[0]


def verify_audit(path: Path, data: Document) -> str:
    """Bind the accepted non-dry-run request to the original namespace and attempt."""
    with path.open("rb") as stream:
        events = [
            event
            for line in stream
            if line.strip()
            and (event := parse_json(line)).get("objectRef", {}).get("namespace")
            == data["namespace"]
        ]
    sealed = claim_seal(events, data["actorUID"])
    e = original_create(events)
    need(
        e["verb"] == "create"
        and e["requestURI"] == f"/api/v1/namespaces/{data['namespace']}/secrets"
        and e["requestReceivedTimestamp"] >= sealed
        and e["user"]["uid"] == data["actorUID"]
        and e["user"]["username"] == data["actor"]
        and e["objectRef"]["name"] == data["secretName"]
        and e["annotations"]["e3-first-create/attempt"] == data["attempt"],
        "foreign or unsealed create",
    )
    return str(e["auditID"])


def verify_object(
    obj: Document, package: Document, scope: dict[str, str], attempt: str
) -> None:
    """Check exact private bytes and immutable object identity without echoing either."""
    meta = obj["metadata"]
    need(
        obj["kind"] == "Secret"
        and obj["type"] == "Opaque"
        and obj["immutable"] is True
        and meta.get("deletionTimestamp") is None
        and meta["annotations"]["perfeng.io/attempt"] == attempt
        and (meta["name"], meta["namespace"])
        == (scope["secretName"], scope["namespace"]),
        "foreign Secret",
    )
    key = scope["secretKey"]
    files = package["files"]
    need(
        package["scope"] == scope
        and set(files) == {key}
        and obj["data"] == {key: b64encode(files[key].encode()).decode()},
        "private package mismatch",
    )


def observe(args: Namespace) -> None:
    """Emit the existing stage signing template only after independent verification."""
    claim = parse_json(args.claim.read_bytes())
    report = parse_json(args.stage.read_bytes())
    obj = parse_json(sys.stdin.buffer.read())
    data = claim["data"]
    (row,) = [
        r for r in report["rows"] if r["requirementDigest"] == data["requirementDigest"]
    ]
    req = row["requirement"]
    scope = server_scope(report, row)
    need(
        report["stage"] == req["stage"] == "foundations"
        and req["kind"] == "Secret"
        and req["role"] == "Storage and Operations"
        and any(
            c["kind"] == "StatefulSet" and c["name"] == "seaweedfs"
            for c in req["consumers"]
        ),
        "foreign requirement",
    )
    need(
        claim["metadata"]["name"] == "e3-server-dispatch"
        and claim["metadata"]["namespace"] == scope["namespace"]
        and claim["immutable"] is True
        and all(data[k] == v for k, v in scope.items())
        and isinstance(data["attempt"], str),
        "foreign claim",
    )
    identity = row["evidenceScope"]["object"]
    need(
        all(identity[k] == obj["metadata"][k] for k in ("uid", "resourceVersion")),
        "foreign object version",
    )
    package = delivery(
        args.package, args.enrollment, scope, data["packageVersion"], recovery=True
    )
    verify_object(obj, package, scope, data["attempt"])
    audit_id = verify_audit(args.audit, data)
    sys.stdout.buffer.write(
        encode(
            dict(
                object=identity,
                attempt=data["attempt"],
                createAuditID=audit_id,
                evidenceJWT=row["evidenceJWT"],
            )
        )
    )
