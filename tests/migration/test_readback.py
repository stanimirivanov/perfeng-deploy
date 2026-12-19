"""Replay the private native observations from one disposable migration qualification."""

import json
import os
import re
from copy import deepcopy
from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path

import pytest
from migration_ledger_model import (
    AttributionRefused,
    attribute_recorded_effect,
    job_audit_observation,
)

from handoff.canonical_json import Encoding, encode, parse_json
from handoff.installer.migration import verify_observation
from qualification.e3 import review_capture
from .evidence import sign_database_observation
from .migration_capture import alter_network, corrupt_capture, native_capture


@pytest.mark.integration
def test_retained_migration_original_transaction():
    location = os.environ.get("PERFENG_MIGRATION21_EVIDENCE")
    if not location:
        pytest.skip("requires native disposable migration observations")
    private_replay(Path(location), positive=False)


@pytest.mark.integration
def test_retained_migration_admission():
    location = os.environ.get("PERFENG_MIGRATION120_POSITIVE")
    if not location:
        pytest.skip("requires a separately authorized positive control")
    private_replay(Path(location), positive=True)


def private_replay(directory, *, positive):
    from preparation.migration_guard import read_window

    try:
        replay(
            directory,
            admission=read_window(directory, "positive.json") if positive else None,
        )
    except (
        AssertionError,
        OSError,
        OverflowError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
    ):
        pytest.fail(
            "Migration evidence unverified. Keep dispatch held and review private evidence.",
            pytrace=False,
        )


def replay(directory, admission=None):
    def read(name):
        return parse_json((directory / name).read_bytes())

    enrollment = Path(os.environ["PERFENG_MIGRATION21_ENROLLMENT"]).resolve(strict=True)
    assert not enrollment.is_relative_to(directory.resolve())
    preview = read("final-preview.json")
    job = read("job.json")
    enrolled = parse_json((enrollment / "migration-destination.json").read_bytes())
    assert (
        "sha256:" + sha256(encode(enrolled)).hexdigest()
        == preview["destination-enrollment-digest"]
    )
    proof = verify_observation(
        enrollment, preview, job, directory / "migration-observation.json"
    )
    event = read("Job-audit.json")
    uid, audit = job_audit_observation(event, preview)
    assert (
        encode(proof["audit"]) == encode(audit)
        and uid == proof["jobUid"] == job["metadata"]["uid"]
    )
    assert preview["requestBody"].encode() == (directory / "request.json").read_bytes()
    mount, pod = read("mount.json"), read("pod.json")
    (template,) = job["spec"]["template"]["spec"]["containers"]
    check_controller(read("Pod-audit.json"), mount, proof, pod, template)
    check_runtime(directory, mount, pod, proof)
    check_database(directory, proof, enrollment, preview)
    expected = read_rows((directory / "expected.json").read_bytes())
    assert "sha256:" + sha256(encode(expected)).hexdigest() == preview["ledger-digest"]
    rows = attribute_recorded_effect(proof, preview, job, enrolled)
    assert [{k: row[k] for k in ("version", "sha256")} for row in rows] == expected
    if admission is not None:
        from preparation.migration_guard import accepted

        accepted(preview, admission, event, job, proof)
    check_altered_evidence(proof, preview, job, enrolled)


def check_altered_evidence(proof, preview, job, enrolled):
    for field in ("peer", "transaction", "commit"):
        changed = deepcopy(proof)
        if field == "peer":
            changed["connection"]["sourcePort"] += 1
        elif field == "commit":
            changed["after"]["transaction"]["status"] = None
        else:
            changed["rows"][0]["xmin"] += 1
        with pytest.raises(AttributionRefused):
            attribute_recorded_effect(changed, preview, job, enrolled)


def check_pod_execution(pod, template):
    spec = pod.get("spec")
    assert isinstance(spec, dict)
    assert spec.get("hostNetwork", False) is False
    for field in ("initContainers", "ephemeralContainers"):
        assert spec.get(field, []) == []
    containers = spec.get("containers")
    assert isinstance(containers, list) and len(containers) == 1
    container = containers[0]
    assert isinstance(container, dict)
    for field in ("name", "image", "command"):
        assert container.get(field) == template[field]
    assert container.get("args", []) == template.get("args", []) == []


def check_controller(event, mount, proof, live, template):
    response = event["responseObject"]
    pod = proof["pod"]
    projected = {
        key: event[key]
        for key in (
            "apiVersion",
            "kind",
            "auditID",
            "level",
            "stage",
            "verb",
            "requestURI",
            "requestReceivedTimestamp",
            "stageTimestamp",
        )
    }
    projected.update(
        code=event["responseStatus"]["code"],
        username=event["user"]["username"],
        creatorUid=event["user"]["uid"],
        impersonatedUser=event.get("impersonatedUser"),
        responseApiVersion=response["apiVersion"],
        responseKind=response["kind"],
        responseUid=response["metadata"]["uid"],
    )
    assert encode(projected) == encode(pod["createAudit"])
    assert mount["annotations"]["io.kubernetes.cri.sandbox-uid"] == pod["uid"]
    for record in (response, live):
        check_pod_execution(record, template)
        metadata = record["metadata"]
        assert metadata["uid"] == pod["uid"]
        assert metadata["namespace"] == pod["namespace"]
        assert metadata["name"] == response["metadata"]["name"]
        assert encode(metadata["ownerReferences"]) == encode([pod["controller"]])
    assert mount["args"] == ["/usr/local/bin/migrate"]
    assert "sha256:" + mount["digest"] == proof["mountedCa"]["digest"]


def utc(seconds):
    return datetime.fromtimestamp(float(seconds), UTC).isoformat()


def check_runtime(directory, mount, pod, proof):
    (container,) = pod["status"]["containerStatuses"]
    assert container["name"] == pod["spec"]["containers"][0]["name"]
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
    check_network(directory / "tcp.txt", mount["link"], conn)


PACKET = re.compile(
    r"([0-9]+(?:\.[0-9]+)?) ifindex ([0-9]+) (\S+) "
    r"([0-9a-fA-F:.]+)\.([0-9]+) > ([0-9a-fA-F:.]+)\.([0-9]+): Flags \[([^\]]+)\],.*"
)


def check_network(path, link, conn):
    """Check all database traffic for the Pod before selecting the signed flow."""
    client = conn["sourceAddress"], conn["sourcePort"]
    server = conn["destinationAddress"], conn["destinationPort"]
    events = []
    for line in path.read_text().splitlines():
        packet = PACKET.fullmatch(line)
        assert packet, "unrecognized TCP record"
        seconds, index, address, src, sport, dst, dport, flags = packet.groups()
        assert src == str(ip_address(src)) and dst == str(ip_address(dst))
        source, target = (src, int(sport)), (dst, int(dport))
        interface = int(index) == link["link_index"]
        if not interface and client[0] not in (src, dst):
            continue
        if server[0] not in (src, dst) and server[1] not in (source[1], target[1]):
            continue
        assert interface and address == link["address"], "Pod interface differs"
        assert (source, target) in ((client, server), (server, client)), (
            "competing database connection"
        )
        assert "R" not in flags, "database connection reset"
        if source == client and ("S" in flags or "F" in flags):
            events.append((flags, utc(seconds)))
    assert events == [("S", conn["openedAt"]), ("F.", conn["closedAt"])], (
        "ambiguous TCP lifecycle"
    )


def read_rows(raw):
    # Use the same duplicate-key and non-finite number checks as signed evidence.
    wrapped = parse_json(b'{"rows":' + raw + b"}")
    assert set(wrapped) == {"rows"} and isinstance(wrapped["rows"], list)
    return wrapped["rows"]


def check_database(directory, proof, enrollment, preview):
    raw = (directory / "post-readback").read_text().strip()
    _, end = json.JSONDecoder().raw_decode(raw)
    commit = parse_json((directory / "commit.json").read_bytes())
    with (directory / "postgres.jsonl").open("rb") as stream:
        # Derive the session from the captured peer before comparing signed claims.
        logs = [parse_json(line) for line in stream]
    record = dict(
        destination=proof["destination"],
        connection=proof["connection"],
        before=parse_json((directory / "before.json").read_bytes()),
        after=parse_json(raw[:end].encode()),
        rows=read_rows(raw[end:].encode()),
        commit={key: commit[key] for key in ("xid", "status")},
        logs=logs,
    )
    fragment = review_capture(record, enrollment, preview)
    assert encode(fragment) == encode({key: proof[key] for key in fragment})


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "rival",
        "unsigned",
        "changed",
        "foreign-key",
        "wrong-job-uid",
        "job-audit",
        "ca",
        "image",
        "status-name",
        "changed-time",
        "pod",
        "audit",
        "scope",
        "job",
        "destination",
        "ledger",
        "log",
    ],
)
def test_signed_replay(tmp_path, monkeypatch, fault):
    root = tmp_path / "capture"
    root.mkdir()
    enrollment = tmp_path / "enrollment"
    enrollment.mkdir()
    api, key = native_capture(root, enrollment, rival=fault == "rival")
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    if fault == "none":
        replay(root)
        monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(root))
        with pytest.raises(AssertionError):
            replay(root)
    else:
        corrupt_capture(root, fault, key)
        with pytest.raises((ValueError, AssertionError)):
            replay(root)
    assert not api.requests and api.effects() == 1


def signed_capture(tmp_path):
    enrollment = tmp_path / "enrollment"
    enrollment.mkdir()
    api, key = native_capture(tmp_path, enrollment)
    preview = parse_json((tmp_path / "final-preview.json").read_bytes())
    path = tmp_path / "migration-observation.json"
    result = parse_json(path.read_bytes())["result"]
    return enrollment, preview, api.job, path, result, key


@pytest.mark.parametrize(
    "section, change",
    [
        ("before", {"schemaOid": 42}),
        ("after", {"transaction": None}),
        ("execute", {"txid": None}),
        ("before", {"xmax": "402"}),
        ("before", {"xmax": "0371"}),
        ("after", {"xmax": "401"}),
        ("after", {"xmax": str(371 + 2**32)}),
        ("after", {"xmax": str(2**64)}),
        ("transaction", {"status": "aborted"}),
        ("transaction", {"xid": 401}),
        ("transaction", {"xid": str(401 + 2**32)}),
        ("execute", {"txid": 401.0}),
        ("execute", {"txid": 400}),
    ],
)
def test_signed_transaction_conflict(tmp_path, section, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    parent = result["after"] if section == "transaction" else result
    parent[section].update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="transaction|INSERT"):
        verify_observation(enrollment, preview, job, path)


def test_signed_transaction_across_wraparound(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["before"]["xmax"] = str(2**32 - 1)
    result["after"]["transaction"]["xid"] = str(2**32 + 401)
    result["after"]["xmax"] = str(2**32 + 402)
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result


@pytest.mark.parametrize(
    "conflict", ["same-socket", "same-session", "same-transaction", "unrelated"]
)
def test_replay_checks_complete_server_log(tmp_path, monkeypatch, conflict):
    root, enrollment = tmp_path / "capture", tmp_path / "enrollment"
    root.mkdir()
    enrollment.mkdir()
    api, _ = native_capture(root, enrollment)
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    extra = dict(api.inserts[0], session_id="abc.2", remote_port=45126, txid=403)
    if conflict == "same-socket":
        extra["remote_port"] = api.inserts[0]["remote_port"]
    if conflict == "same-session":
        extra["session_id"] = api.inserts[0]["session_id"]
    if conflict == "same-transaction":
        extra["txid"] = api.inserts[0]["txid"]
    with (root / "postgres.jsonl").open("ab") as logs:
        logs.write(encode(extra, Encoding.COMPACT_ASCII) + b"\n")
    if conflict == "unrelated":
        replay(root)
    else:
        with pytest.raises(ValueError, match="session|socket|transaction"):
            replay(root)
    assert not api.requests and api.effects() == 1


@pytest.mark.parametrize(
    "section, change",
    [
        ("authorized", {"session_id": "abc.2"}),
        ("execute", {"line_num": 1}),
        ("authorized", {"line_num": True}),
        ("execute", {"remote_host": "10.244.0.23"}),
        ("authorized", {"remote_host": "non-numeric"}),
        ("execute", {"timestamp": "9999-12-31 23:59:59.999 UTC"}),
        ("authorized", {"remote_port": 41512.0}),
        ("execute", {"remote_port": 41513}),
        ("authorized", {"user": "another"}),
        ("execute", {"dbname": "other"}),
        ("execute", {"error_severity": "ERROR"}),
        (
            "authorized",
            {
                "message": "connection authorized: user=perfeng_migration database=perfeng"
            },
        ),
        ("execute", {"message": "COMMIT"}),
        ("execute", {"timestamp": "2026-01-01 00:00:02.001"}),
        ("authorized", {"timestamp": "2026-01-01 00:00:02.002 UTC"}),
        ("before", {"observedAt": "2026-01-01T00:00:01.100Z"}),
        ("after", {"observedAt": "2026-01-01T00:00:02.001999Z"}),
    ],
)
def test_signed_session_conflict(tmp_path, section, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result[section].update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="PostgreSQL|completed ledger INSERT"):
        verify_observation(enrollment, preview, job, path)


def test_signed_session_same_millisecond(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["authorized"]["timestamp"] = result["execute"]["timestamp"]
    result["rows"][0]["applied_at"] = "2026-01-01T00:00:02.001999Z"
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result
    result["rows"][0]["applied_at"] = "2026-01-01T00:00:02.002000Z"
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="migration ledger differs"):
        verify_observation(enrollment, preview, job, path)


@pytest.mark.parametrize(
    "case",
    [
        "other-port",
        "other-server",
        "other-destination-port",
        "reply",
        "other-interface",
        "other-source",
        "other-link",
        "reset",
        "reversed",
        "duplicate",
        "malformed",
        "reverse-reset",
        "partial-flow",
        "unrelated",
    ],
)
def test_replay_checks_complete_network_capture(tmp_path, monkeypatch, case):
    root, enrollment = tmp_path / "capture", tmp_path / "enrollment"
    root.mkdir()
    enrollment.mkdir()
    api, _ = native_capture(root, enrollment)
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    alter_network(root, case)
    if case in {"unrelated", "reply"}:
        replay(root)
    else:
        with pytest.raises(AssertionError):
            replay(root)
    assert not api.requests and api.effects() == 1


@pytest.mark.parametrize(
    "change",
    [
        {"attempt": "replayed"},
        {"requestDigest": "sha256:" + "0" * 64},
        {"username": "system:serviceaccount:perf-platform:another"},
        {"creatorUid": "different-principal"},
        {"impersonatedUser": {"username": "rival"}},
        {"auditID": ""},
        {"stageTimestamp": None},
        {"requestReceivedTimestamp": "2025-12-31T23:59:59"},
        {"stage": "RequestReceived"},
        {"verb": "patch"},
        {"code": 201.0},
        {"code": 409},
        {"requestURI": "/apis/batch/v1/namespaces/other/jobs"},
        {"requestURI": "/apis/batch/v1/namespaces/perf-platform/jobs?dryRun=All"},
        {"requestReceivedTimestamp": "2025-12-31T23:59:58Z"},
        {"stageTimestamp": "2025-12-31T23:59:59.599Z"},
        {
            "requestReceivedTimestamp": "2026-01-01T00:00:01Z",
            "stageTimestamp": "2026-01-01T00:00:02Z",
        },
    ],
)
def test_signed_job_audit_conflict(tmp_path, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["audit"].update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="original Job audit"):
        verify_observation(enrollment, preview, job, path)


def test_signed_job_audit_during_start_second(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    audit = result["audit"]
    audit.update(
        requestURI=audit["requestURI"] + "?timeout=20s",
        requestReceivedTimestamp="2026-01-01T00:00:00.100Z",
        stageTimestamp="2026-01-01T00:00:00.200Z",
    )
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result


@pytest.mark.parametrize("record", ["Pod-audit", "pod"])
@pytest.mark.parametrize(
    "change",
    [
        "image",
        "name",
        "command",
        "args",
        "missing-spec",
        "extra-container",
        "initContainers",
        "ephemeralContainers",
        "hostNetwork",
    ],
)
def test_replay_checks_pod_execution(tmp_path, monkeypatch, record, change):
    root, enrollment = tmp_path / "capture", tmp_path / "enrollment"
    root.mkdir()
    enrollment.mkdir()
    api, _ = native_capture(root, enrollment)
    monkeypatch.setenv("PERFENG_MIGRATION21_ENROLLMENT", str(enrollment))
    path = root / f"{record}.json"
    document = parse_json(path.read_bytes())
    pod = document.get("responseObject", document)
    spec = pod["spec"]
    if change == "missing-spec":
        del pod["spec"]
    elif change == "extra-container":
        spec["containers"].append({"name": "other"})
    elif change in ("initContainers", "ephemeralContainers"):
        spec[change] = [{"name": "other"}]
    elif change == "hostNetwork":
        spec[change] = True
    else:
        spec["containers"][0][change] = (
            ["other"] if change in ("args", "command") else "other"
        )
    path.write_bytes(encode(document))
    with pytest.raises(AssertionError):
        replay(root)
    assert not api.requests and api.effects() == 1


@pytest.mark.parametrize(
    "section, change",
    [
        ("pod", {"uid": ""}),
        ("pod", {"namespace": "other"}),
        ("pod", {"controller": None}),
        ("pod", {"createAudit": None}),
        ("controller", {"uid": "another-job"}),
        ("controller", {"name": "another-job"}),
        ("controller", {"controller": 1}),
        ("controller", {"blockOwnerDeletion": False}),
        ("createAudit", {"creatorUid": "different-controller"}),
        ("createAudit", {"username": "rival"}),
        ("createAudit", {"impersonatedUser": {"uid": "other"}}),
        ("createAudit", {"responseUid": "replacement"}),
        ("createAudit", {"responseKind": "Job"}),
        ("createAudit", {"code": 201.0}),
        ("createAudit", {"stage": "ResponseStarted"}),
        ("createAudit", {"level": "Metadata"}),
        ("createAudit", {"verb": "patch"}),
        (
            "createAudit",
            {"requestURI": "/api/v1/namespaces/perf-platform/pods?dryRun=All"},
        ),
        ("createAudit", {"requestReceivedTimestamp": "2025-12-31T23:59:58Z"}),
        ("createAudit", {"stageTimestamp": "2026-01-01T00:00:00.500Z"}),
        ("createAudit", {"stageTimestamp": "2026-01-01T00:00:30Z"}),
        ("createAudit", {"stageTimestamp": "2026-01-01T00:00:00.700"}),
        ("createAudit", {"unexpected": True}),
    ],
)
def test_signed_pod_conflict(tmp_path, section, change):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    pod = result["pod"]
    target = pod if section == "pod" else pod[section]
    target.update(change)
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="original Job Pod"):
        verify_observation(enrollment, preview, job, path)


def test_signed_pod_requires_separate_audit(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["pod"]["createAudit"]["auditID"] = result["audit"]["auditID"]
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="original Job Pod"):
        verify_observation(enrollment, preview, job, path)


def test_signed_pod_before_job_acknowledgement(tmp_path):
    enrollment, preview, job, path, result, key = signed_capture(tmp_path)
    result["audit"]["stageTimestamp"] = "2026-01-01T00:00:00.800Z"
    sign_database_observation(path, preview, result, key)
    assert verify_observation(enrollment, preview, job, path) == result

    del result["pod"]["createAudit"]["impersonatedUser"]
    sign_database_observation(path, preview, result, key)
    with pytest.raises(ValueError, match="original Job Pod create audit"):
        verify_observation(enrollment, preview, job, path)
