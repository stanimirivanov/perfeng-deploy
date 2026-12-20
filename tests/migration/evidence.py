"""Retained migration evidence checks."""

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import jwt
from activation.stage import (
    scope_uri,
)
from migration_ledger_model import (
    AttributionRefused,
    attribute_recorded_effect,
    job_audit_observation,
)
from migration_wire import (
    CLIENT_ADDRESS,
    NAME,
    POD_UID,
)

from .release import DATABASE_DESTINATION, JOB_CONTROLLER_UID, NAMESPACE


def check_recorded_rows(enrollment, preview, job, result):
    assert recorded_rows(enrollment, preview, job, result) == [
        {key: row[key] for key in ("version", "sha256", "applied_at")}
        for row in result["rows"]
    ]


def recorded_rows(enrollment, preview, job, result):
    pins = json.loads((enrollment / "migration-destination.json").read_bytes())
    return attribute_recorded_effect(result, preview, job, pins)


def attribution_held(readback):
    return (
        readback.returncode == 1
        and not readback.stdout
        and readback.stderr.splitlines()
        == [
            "handoff refused: migration ledger attribution is held pending Deploy review",
            "Do not resubmit. Reconcile the original claim, Job audit and database effect with Infrastructure and Database.",
        ]
    )


def model_recovery(api, preview, command, readback):
    """Apply the proposed verdict only to records from the synthetic recorder."""
    if not attribution_held(readback):
        return readback
    assert api.job is not None
    observation = Path(command[command.index("--recover") + 1])
    enrollment = Path(command[command.index("--checkout-enrollment") + 1])
    pins = json.loads((enrollment / "migration-destination.json").read_bytes())
    proof = json.loads(observation.read_bytes())["result"]
    try:
        rows = attribute_recorded_effect(proof, preview, api.job, pins)
    except AttributionRefused as exc:
        return subprocess.CompletedProcess(readback.args, 1, "", str(exc))
    report = {
        "jobUid": proof["jobUid"],
        "state": "attributed-in-recorder",
        "checkpoint": {
            key: preview[key]
            for key in (
                "descriptor",
                "target-uid",
                "ledger-digest",
                "destination-enrollment-digest",
            )
        }
        | {"jobUid": proof["jobUid"], "rowCount": len(rows), "eligibleForC11": False},
        "ledger": rows,
    }
    return subprocess.CompletedProcess(readback.args, 0, json.dumps(report), "")


def database_observation(file, preview, api, key, **overrides):
    result = recorded_result(preview, api, **overrides)
    return sign_database_observation(file, preview, result, key)


def recorded_pod(job_uid, controller_uid):
    return {
        "uid": POD_UID,
        "ip": CLIENT_ADDRESS,
        "namespace": NAMESPACE,
        "controller": {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "name": NAME,
            "uid": job_uid,
            "controller": True,
            "blockOwnerDeletion": True,
        },
        "createAudit": {
            "apiVersion": "audit.k8s.io/v1",
            "kind": "Event",
            "auditID": "872f302a-ce96-4fda-8a15-e80e508aec77",
            "level": "RequestResponse",
            "stage": "ResponseComplete",
            "verb": "create",
            "code": 201,
            "requestURI": f"/api/v1/namespaces/{NAMESPACE}/pods",
            "username": "system:serviceaccount:kube-system:job-controller",
            "creatorUid": controller_uid,
            "impersonatedUser": None,
            "requestReceivedTimestamp": "2026-01-01T00:00:00.600Z",
            "stageTimestamp": "2026-01-01T00:00:00.700Z",
            "responseApiVersion": "v1",
            "responseKind": "Pod",
            "responseUid": POD_UID,
        },
    }


def recorded_mount(digest):
    return {
        "podUid": POD_UID,
        "path": "/etc/perfeng/postgres-trust/ca.pem",
        "digest": digest,
        "observedAt": "2026-01-01T00:00:00.900Z",
        "containerStartedAt": "2026-01-01T00:00:00.925Z",
        "unchangedThrough": "2026-01-01T00:00:03Z",
    }


def recorded_snapshot(destination):
    return dict(
        systemIdentifier=destination["systemIdentifier"],
        databaseOid=destination["databaseOid"],
        serverAddress=destination["serverAddress"],
        db=destination["database"],
        ssl=True,
        readOnly="on",
    )


def recorded_result(preview, api, **overrides):
    audit_uid, audit = job_audit_observation(api.job_create_audit, preview)
    return {
        "schemaVersion": 2,
        "jobUid": audit_uid,
        "destination": DATABASE_DESTINATION,
        "audit": audit,
        "pod": recorded_pod(api.job["metadata"]["uid"], JOB_CONTROLLER_UID),
        "mountedCa": recorded_mount(DATABASE_DESTINATION["tlsCaDigest"]),
        "connection": api.connection,
        "authorized": next(iter(api.authorizations), None),
        "execute": next(iter(api.inserts), None),
        "before": {
            **recorded_snapshot(DATABASE_DESTINATION),
            "observedAt": "2025-12-31T23:59:58Z",
            "schemaOid": None,
            "xmax": "371",
        },
        "after": {
            **recorded_snapshot(DATABASE_DESTINATION),
            "observedAt": "2026-01-01T00:00:05Z",
            "xmax": "412",
            "transaction": {
                "status": "committed",
                "xid": str(api.inserts[0]["txid"]) if api.inserts else None,
            },
        },
        "rows": api.ledger(with_xmin=True),
        **overrides,
    }


def sign_database_observation(file, preview, result, key):
    scope = {k: v for k, v in preview.items() if k not in {"requestBody", "admission"}}
    subject = {
        "targetUid": preview["target-uid"],
        "migration": scope,
        "observation": result,
    }
    now = int(datetime.now(UTC).timestamp())
    claims = {
        "sub": scope_uri(subject),
        "iss": scope_uri([preview["target-uid"], "Database"]),
        "aud": "https://github.com/stanimirivanov/perfeng-deploy#verify-stage",
        "iat": now - 1,
        "exp": now + 60,
    }
    token = jwt.encode(
        claims,
        key,
        algorithm="ES256",
        headers={"typ": "perfeng-stage-evidence+jwt"},
    )
    file.write_text(json.dumps({"result": result, "jwt": token}))
    return str(file)
