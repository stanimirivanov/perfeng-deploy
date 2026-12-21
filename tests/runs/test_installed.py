"""Read the same accepted Run and verify its registered bytes through the installer."""

import json
from importlib import resources
from pathlib import Path
import subprocess
import sys
from time import monotonic
from hashlib import sha256
import pytest
from activation.stage import checkout as checkout, recording_processes, Destination
from activation.session import session_for, save
from checkout_fixtures import release
from ci_transport import UID, registry
from handoff.installer import main, Route
from handoff.runs import Attempt, locked_session
from installer.proposals import read_only
from handoff.canonical_json import encode

RID = "perf-20261215-190602-a4ae954c"


def run_release():
    value = release()
    value.selection["runtimeTemplates"]["deployment"] = "unused"
    name = "app-sample-sut"
    value.graph[0].manifest["metadata"]["name"] = name
    value.graph[1] = value.graph[1]._replace(application=name)
    value.graph[1].manifest["data"] = registry()
    value.applications[1]["name"] = name
    return value


REPLAY = """
import json,sys
from pathlib import Path
from handoff.runs import Attempt, locked_session
session=Path(sys.argv[1])
subject,key,body,row,selection=json.load(sys.stdin)
def replay(header,payload):
    assert [header,payload.decode()]==[key,body]
    print("replayed")
    return 201,json.dumps(row).encode()
with locked_session(session):
    attempt=Attempt.resume(session)
    assert attempt.completed(selection) is None
    print(attempt.exchange(subject,replay))
"""


def uncertain(session, monkeypatch, capsys):
    with read_only(session, monkeypatch):
        for command in ("run-status", "verify-original"):
            assert main([command, str(session)]) == 1
            reply = capsys.readouterr()
            assert not reply.out
            assert (
                "[checkout-access]: Run acceptance uncertain. Keep the original intent and reconcile with Control Plane"
                in reply.err
            )
    assert not (session / "ci-run/accepted.json").exists()


def recover(session, binding, monkeypatch, capsys):
    sends = []
    rows = {}

    def lost(key, body):
        saved = json.loads((session / "ci-run/intent.json").read_bytes())
        assert saved["key"] == key and saved["binding"] == binding
        pair = (binding["subject"], key)
        sends.append((pair, body))
        rows[pair] = dict(id=RID, request=json.loads(body))
        raise TimeoutError

    with locked_session(session):
        attempt = Attempt.start(session, binding)
    uncertain(session, monkeypatch, capsys)
    with locked_session(session), pytest.raises(TimeoutError):
        attempt.exchange(binding["subject"], lost)
    uncertain(session, monkeypatch, capsys)
    ((pair, body),) = sends
    selection = binding.copy()
    subject = selection.pop("subject")
    site = Path(str(resources.files("handoff"))).resolve().parent
    child = subprocess.run(
        [sys.executable, "-P", "-c", REPLAY, str(session)],
        input=encode([subject, pair[1], body.decode(), rows[pair], selection]),
        cwd=session.parent,
        env={"PYTHONPATH": str(site)},
        check=True,
        timeout=20,
        capture_output=True,
    )
    assert child.stdout.decode().splitlines() == ["replayed", RID]
    with locked_session(session):
        assert Attempt.resume(session).completed(selection) == RID
    assert len(rows) == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [run_release], indirect=True)
def test_receipt_handoff(checkout, capsys, monkeypatch, record_property):
    began = monotonic()
    recording_processes(monkeypatch, Destination())
    session = session_for(checkout, UID)
    gateway = dict(
        targetUid=UID,
        api="https://api.checkout-439.test:18459",
        issuer="https://issuer.checkout-439.test:18459/realms/checkout-439",
        caSha256=sha256(b"gateway").hexdigest(),
    )
    save(session / "enrollment/first-create" / (UID + ".gateway.json"), gateway)
    policy = dict(
        id="policy",
        version="1",
        sha256=sha256(registry()["policies--checkout-smoke.json"].encode()).hexdigest(),
    )
    request = dict(
        testSuite="checkout-api",
        catalogue="catalogue",
        profile="smoke",
        candidate=dict(gitSha="a" * 40, image="image"),
        environment=dict(id="id", version="1", sha256="digest"),
        policy=policy,
    )
    binding = dict(
        descriptor=checkout[1],
        target=UID,
        gateway=sha256(encode(gateway)).hexdigest(),
        request=request,
        subject="private-ci",
        ciKeySha256="a" * 64,
    )
    recover(session, binding, monkeypatch, capsys)
    args = ["run-status", str(session)]
    assert Route.parse(args).effect == "read"
    with read_only(session, monkeypatch):
        assert main(args) == 0
    assert json.loads(capsys.readouterr().out) == dict(runId=RID, status="accepted")
    original = dict(
        kind="AnalysisResult",
        schemaVersion=1,
        runId=RID,
        testId="checkout-api",
        candidateArtifact={"runId": RID},
        policy=dict(policy, mode="inform"),
        private="private-content",
    )
    data = encode(original)
    meta = dict(
        id="11111111-1111-4111-8111-111111111111",
        runId=RID,
        kind="normalized",
        uri="s3://private-store/report",
        format="analysis-result/v1",
        mediaType="application/json",
        sizeBytes=len(data),
        sha256=sha256(data).hexdigest(),
    )
    report = session / "ci-run/original.json"
    artifacts = session / "ci-run/artifacts.json"
    report.write_bytes(data)
    save(artifacts, dict(artifacts=[meta]))
    verify = ["verify-original", str(session)]
    with read_only(session, monkeypatch):
        assert main(verify) == 0
    assert json.loads(capsys.readouterr().out) == dict(
        runId=RID, status="verified", sizeBytes=len(data), sha256=meta["sha256"]
    )
    record_property("recorded_run_seconds", round(monotonic() - began, 3))
    check_refusals(session, original, meta, verify, capsys)
    record_property("proposal", "checkout-ci-gateway")


def check_refusals(session, original, meta, verify, capsys):
    report = session / "ci-run/original.json"
    artifacts = session / "ci-run/artifacts.json"
    data = encode(original)
    policy = original["policy"]
    for records in ([], [meta, meta]):
        save(artifacts, dict(artifacts=records))
        refused(verify, capsys)
    save(artifacts, dict(artifacts=[meta]))
    report.unlink()
    refused(verify, capsys)
    report.write_bytes(b"x" * 1048577)
    refused(verify, capsys)
    for raw, ref in [
        (data + b" ", meta),
        (data, dict(meta, sizeBytes=len(data) + 1)),
        (data, dict(meta, sha256="0" * 64)),
        (data, dict(meta, runId="other")),
    ]:
        report.write_bytes(raw)
        save(artifacts, dict(artifacts=[ref]))
        refused(verify, capsys)
    for change in (
        dict(runId="other"),
        dict(candidateArtifact=dict(runId="other")),
        dict(policy=dict(policy, sha256="b" * 64)),
        dict(policy=dict(policy, version="2")),
    ):
        raw = encode({**original, **change})
        report.write_bytes(raw)
        save(
            artifacts,
            dict(
                artifacts=[
                    dict(meta, sizeBytes=len(raw), sha256=sha256(raw).hexdigest())
                ]
            ),
        )
        refused(verify, capsys)


def refused(args, capsys):
    assert main(args) == 1
    result = capsys.readouterr()
    assert not result.out and "private-" not in result.err and "original" in result.err
