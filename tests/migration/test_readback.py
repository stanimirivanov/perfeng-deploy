"""Replay the private native observations from one disposable migration qualification."""

import json
import os
import re
from copy import deepcopy
from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
from pathlib import Path

import pytest
from migration_ledger_model import (
    AttributionRefused,
    attribute_recorded_effect,
    job_audit_observation,
)

from handoff.canonical_json import encode


@pytest.mark.integration
def test_retained_migration_original_transaction():
    location = os.environ.get("PERFENG_MIGRATION21_EVIDENCE")
    if not location:
        pytest.skip("requires native disposable migration observations")
    replay(Path(location))


@pytest.mark.integration
def test_retained_migration_admission():
    location = os.environ.get("PERFENG_MIGRATION120_POSITIVE")
    if not location:
        pytest.skip("requires a separately authorized positive control")
    from handoff.canonical_json import parse_json

    directory = Path(location)
    try:
        replay(
            directory, admission=parse_json((directory / "positive.json").read_bytes())
        )
    except (
        AssertionError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
    ):
        pytest.fail(
            "Positive control unverified. Keep dispatch held and review private evidence.",
            pytrace=False,
        )


def replay(directory, admission=None):
    def read(name):
        return json.loads((directory / name).read_bytes())

    preview = read("final-preview.json")
    job = read("job.json")
    enrolled = read("migration-destination.json")
    proof = read("observed-result.json")
    uid, audit = job_audit_observation(read("Job-audit.json"), preview)
    assert proof["audit"] == audit and uid == proof["jobUid"] == job["metadata"]["uid"]
    assert preview["requestBody"].encode() == (directory / "request.json").read_bytes()
    check_controller(read("Pod-audit.json"), read("mount.json"), proof)
    check_runtime(directory, read("mount.json"), read("pod.json"), proof)
    check_database(directory, proof, enrolled["destination"])
    expected = read("expected.json")
    assert "sha256:" + sha256(encode(expected)).hexdigest() == preview["ledger-digest"]
    rows = attribute_recorded_effect(proof, preview, job, enrolled)
    assert [{k: row[k] for k in ("version", "sha256")} for row in rows] == expected
    if admission is not None:
        from preparation.migration_guard import accepted

        accepted(preview, admission, read("Job-audit.json"), job, proof)
    for field in ("peer", "transaction"):
        changed = deepcopy(proof)
        if field == "peer":
            changed["connection"]["sourcePort"] += 1
        else:
            changed["rows"][0]["xmin"] += 1
        with pytest.raises(AttributionRefused):
            attribute_recorded_effect(changed, preview, job, enrolled)


def check_controller(event, mount, proof):
    response = event["responseObject"]
    pod = proof["pod"]
    assert event["responseStatus"]["code"] == 201
    assert event["auditID"] == pod["createAudit"]["auditID"]
    assert event["user"]["uid"] == pod["createAudit"]["creatorUid"]
    assert (
        response["metadata"]["uid"]
        == pod["uid"]
        == mount["annotations"]["io.kubernetes.cri.sandbox-uid"]
    )
    assert response["metadata"]["ownerReferences"] == [pod["controller"]]
    assert mount["args"] == ["/usr/local/bin/migrate"]
    assert "sha256:" + mount["digest"] == proof["mountedCa"]["digest"]


def utc(seconds):
    return datetime.fromtimestamp(float(seconds), UTC).isoformat()


def check_runtime(directory, mount, pod, proof):
    (container,) = pod["status"]["containerStatuses"]
    assert container["containerID"] == "containerd://" + mount["container"]
    assert mount["args"] == pod["spec"]["containers"][0]["command"]
    assert (
        mount["annotations"]["io.kubernetes.cri.image-name"]
        == pod["spec"]["containers"][0]["image"]
    )
    (event,) = re.findall(
        r"^\s*migrate\s+(\d+)\s+\[\d+\]\s+([0-9.]+): sched:sched_process_exec: filename=/usr/local/bin/migrate ",
        (directory / "exec.txt").read_text(),
        re.M,
    )
    pid, mono = event
    assert int(pid) == mount["pid"]
    offset = Decimal(mount["time"] - mount["monotonic"]) / 10**9
    assert utc(Decimal(mono) + offset) == proof["mountedCa"]["containerStartedAt"]
    conn = proof["connection"]
    assert conn["sourceAddress"] == pod["status"]["podIP"]
    route = f"{conn['sourceAddress']}.{conn['sourcePort']} > {conn['destinationAddress']}.{conn['destinationPort']}:"
    peer = f"ifindex {mount['link']['link_index']} {mount['link']['address']} "
    packets = [
        s
        for s in (directory / "tcp.txt").read_text().splitlines()
        if peer in s and route in s
    ]
    (opened,) = [s for s in packets if " Flags [S]," in s]
    (closed,) = [s for s in packets if " Flags [F.]," in s]
    assert (utc(opened.split()[0]), utc(closed.split()[0])) == (
        conn["openedAt"],
        conn["closedAt"],
    )


def check_database(directory, proof, destination):
    before = json.loads((directory / "before.json").read_bytes())
    raw = (directory / "post-readback").read_text().strip()
    after, end = json.JSONDecoder().raw_decode(raw)
    assert before == proof["before"] and before["schemaOid"] is None
    for observation in (before, after):
        assert observation["systemIdentifier"] == destination["systemIdentifier"]
        assert observation["databaseOid"] == destination["databaseOid"]
        assert (
            observation["serverAddress"].split("/")[0] == destination["serverAddress"]
        )
        assert observation["db"] == destination["database"]
        assert observation["ssl"] and observation["readOnly"] == "on"
    assert proof["rows"] == json.loads(raw[end:])
    commit = json.loads((directory / "commit.json").read_bytes())
    assert proof["after"] == {
        **after,
        "transaction": {k: commit[k] for k in ("status", "xid")},
    }
    with (directory / "postgres.jsonl").open() as stream:
        session = [
            e
            for line in stream
            if (e := json.loads(line)).get("session_id")
            == proof["authorized"]["session_id"]
        ]
    assert proof["authorized"] in session
    inserts = [
        e
        for e in session
        if "  execute " in e["message"]
        and ": INSERT INTO perfeng_control.schema_migrations(version,sha256) VALUES ($1,$2)"
        in e["message"]
    ]
    assert len(inserts) == len(proof["rows"]) and inserts[-1] == proof["execute"]
    assert all(str(e["txid"]) == commit["xid"] for e in inserts)
