"""Installed foundation routes fail closed without an authenticated session."""

from copy import deepcopy
from uuid import uuid4
import os

import pytest

from handoff.installer import Route, main


import json
import subprocess
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec
from activation.session import session_for
from activation.stage import (
    SERVER,
    Destination,
    recording_processes,
    staged_release,
    enroll_keys,
    install_claim,
)
from preparation.claims import Claim
from storage.first_delivery import seal
from installer.proposals import read_only
from .observer import UID, reconciled_graph
from .sync_reply import SyncReply


@pytest.mark.parametrize(
    "command", ["deliver-seaweedfs", "sync-postgres", "sync-seaweedfs"]
)
def test_missing_binding(tmp_path, command, capsys):
    tmp_path.chmod(0o700)
    args = [command, str(tmp_path)]
    assert Route.parse(args).effect == "target-write"
    assert main(args) == 1
    result = capsys.readouterr()
    assert not result.out and "private session access" in result.err


APPS = ["perfeng-checkout-439-" + n for n in ("postgres", "seaweedfs")]
pytestmark = pytest.mark.integration


def selection():
    selected = staged_release()
    for i, r in enumerate(selected.graph):
        if r.manifest["metadata"]["name"] == "foundations":
            r.manifest["metadata"]["name"] = APPS[0]
        if r.application == "foundations":
            selected.graph[i] = r._replace(application=APPS[0])
        if r.manifest["metadata"]["name"] == "seaweedfs":
            pod = r.manifest["spec"]
            pod["containers"][0].pop("envFrom")
            pod["volumes"] = [
                {
                    "name": "server",
                    "secret": {
                        "secretName": SERVER,
                        "items": [{"key": "s3.json", "path": "s3.json"}],
                    },
                }
            ]
            r.manifest.update(
                apiVersion="apps/v1",
                kind="StatefulSet",
                spec={"template": {"spec": r.manifest["spec"]}},
            )
    for item in selected.deliveries["inputs"]:
        if "producer" in item:
            item["producer"]["application"] = APPS[0]
    selected.deliveries["contracts"][-1]["application"] = APPS[0]
    selected.applications[1]["name"] = APPS[0]

    other = deepcopy(selected.graph[0])
    other.manifest["metadata"]["name"] = APPS[1]
    selected.graph.append(other)
    selected.applications.append(dict(selected.applications[1], name=APPS[1]))
    resource = next(
        r
        for r in selected.graph
        if r.application == APPS[0] and r.manifest["kind"] == "ServiceAccount"
    )
    other = deepcopy(resource)
    other.manifest["metadata"]["name"] = "other"
    selected.graph.append(other._replace(application=APPS[1]))
    return selected


# Independent matrix for selection(): one issuer ServiceAccount, its peer
# and the SeaweedFS StatefulSet share one namespace and one repository.
SCOPE = {
    "sourceRepos": [
        "oci://ghcr.io/stanimirivanov/registry-qualification-a-retained/argo"
    ],
    "destinations": [
        {"namespace": "perf-platform", "server": "https://kubernetes.default.svc"}
    ],
    "namespaceResourceWhitelist": [
        {"group": "", "kind": "ServiceAccount"},
        {"group": "apps", "kind": "StatefulSet"},
    ],
}


def project():
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "AppProject",
        "metadata": {
            "name": "perfeng-checkout-439",
            "namespace": "argocd",
            "uid": "project-uid",
        },
        "spec": deepcopy(SCOPE),
    }


class Wire:
    def __init__(self, patch):
        self.api = Destination()
        self.api.cluster_uid = UID
        recording_processes(patch, self.api)
        self.original = subprocess.run
        self.claim_reads = 0
        self.writes = []
        self.sync_effects = []
        self.patches = []
        self.project = project()
        self.apps = {}
        self.secret = False
        patch.setattr(subprocess, "run", self.run)

    def run(self, cmd, **kwargs):
        if cmd[0] == "curl" and "--data-binary" in cmd:
            self.writes.append("POST")
            return subprocess.CompletedProcess(cmd, 1, b"", b"")
        if cmd[0] != "kubectl" or cmd[6] == "config":
            return self.original(cmd, **kwargs)
        if cmd[6] == "auth":
            token = json.loads(Path(cmd[2]).read_bytes())["users"][0]["user"]["token"]
            actor = {
                "creator-token": "perf-platform:perfeng-e3-secret-writer",
                "sync-token": "argocd:foundation-sync",
            }.get(token, "perf-platform:stage-observer")
            doc = {
                "status": {
                    "userInfo": {
                        "username": "system:serviceaccount:" + actor,
                        "uid": "observer-uid" if token == "test-token" else "actor",
                    }
                }
            }
        elif cmd[6:8] == ["get", "namespaces"]:
            doc = {"kind": "Namespace", "metadata": {"name": "kube-system", "uid": UID}}
        elif cmd[6:9] == ["get", "appprojects.argoproj.io", "perfeng-checkout-439"]:
            return self.read_project(cmd)
        elif cmd[6] == "get":
            assert cmd[8] in self.apps, cmd[6:9]
            doc = self.apps[cmd[8]]
        elif cmd[8] == "patch":
            self.writes.append("PATCH")
            if cmd[9] == "configmap":
                return self.seal_claim(cmd)
            else:
                self.accept_sync(cmd, kwargs["input"])
        elif cmd[8:11] == ["get", "configmap", "e3-first-create"]:
            doc = {"immutable": True, "data": self.parameter}
        else:
            assert cmd[8:11] == ["get", "configmap", "e3-server-dispatch"]
            self.claim_reads += 1
            doc = self.claim
        return subprocess.CompletedProcess(cmd, 0, json.dumps(doc).encode(), b"")

    def seal_claim(self, cmd):
        if not self.approval.seal(cmd, self.claim):
            return subprocess.CompletedProcess(cmd, 1, b"")
        return subprocess.CompletedProcess(cmd, 0, json.dumps(self.claim).encode())

    def read_project(self, cmd):
        assert cmd[9:11] == ["--namespace", "argocd"]
        token = json.loads(Path(cmd[2]).read_bytes())["users"][0]["user"]["token"]
        assert token == "test-token"
        body = b"" if self.project is None else json.dumps(self.project).encode()
        return subprocess.CompletedProcess(cmd, 0, body, b"")

    def accept_sync(self, cmd, data):
        self.patches.append(cmd[10])
        app = self.apps[cmd[10]]
        patch = json.loads(data)
        assert [op["value"] for op in patch[:2]] == ["app-uid", "15"]
        app["operation"] = patch[2]["value"]
        self.sync_effects.append(cmd[10])
        raise subprocess.TimeoutExpired(cmd, 12)


def prepare_storage(session, row, wire, digest, patch):
    scope = dict(
        descriptor=digest,
        targetUid=UID,
        requirementDigest=row["requirementDigest"],
        namespace="perf-platform",
        secretName=SERVER,
        secretKey="s3.json",
    )
    wire.parameter = dict(
        actor="system:serviceaccount:perf-platform:perfeng-e3-secret-writer",
        actorUID="actor",
        attempt="one",
        packageVersion="v1",
        secretName=SERVER,
        secretKey="s3.json",
    )
    wire.approval = Claim(
        "creator-token", "e3-server-dispatch", "claim", "9", {**scope, **wire.parameter}
    )
    wire.claim = wire.approval.current
    package = dict(
        scope=scope,
        packageVersion="v1",
        files={"s3.json": json.dumps({"identities": [{"name": "synthetic"}]})},
    )
    seal(
        session / "foundations",
        session / "enrollment/first-create",
        package,
        monkeypatch=patch,
    )


def server_row(session, capsys):
    assert main(["preflight", str(session), "--stage", "foundations"]) == 1
    result = json.loads(capsys.readouterr().out)
    return next(row for row in result["rows"] if row["requirement"]["name"] == SERVER)


def enrolled_foundations(checkout, monkeypatch):
    session = session_for(checkout, UID)
    directory = session / "foundations"
    directory.mkdir()
    for name, source in (("storage", "creator"), ("sync", "sync")):
        (directory / (name + ".kubeconfig")).write_bytes(
            (session / "activation" / (source + ".kubeconfig")).read_bytes()
        )
    grant = dict(
        descriptor=checkout[1],
        targetUid=UID,
        storageUid="actor",
        syncUid="actor",
        attempt="one",
        packageVersion="v1",
        applications=dict.fromkeys(APPS, "app-uid"),
        syncAttempts={name: str(uuid4()) for name in APPS},
    )
    (session / "enrollment/foundations.json").write_text(json.dumps(grant))
    wire = Wire(monkeypatch)
    wire.apps = reconciled_graph(session, checkout[1])
    return session, wire


@pytest.mark.parametrize("checkout", [selection], indirect=True)
@pytest.mark.parametrize(
    "command", ["deliver-seaweedfs", "sync-postgres", "sync-seaweedfs"]
)
def test_resume(checkout, command, monkeypatch, capsys, record_property):
    session, wire = enrolled_foundations(checkout, monkeypatch)
    args = [command, str(session)]
    if command == "deliver-seaweedfs":
        wire.api.objects.clear()
        prepare_storage(
            session, server_row(session, capsys), wire, checkout[1], monkeypatch
        )
        check_spent_attempt(session, wire, monkeypatch, capsys)
        record_property("proposal", "storage-writer-tenure")
    else:
        exercise_sync(session, wire, args, capsys, record_property)
        name = "perfeng-checkout-439-" + command.removeprefix("sync-")
        assert wire.patches == wire.sync_effects == [name]
        record_property("patch_requests", wire.patches.count(name))
        record_property("simulated_effects", wire.sync_effects.count(name))
        record_property(
            "project_phase",
            json.loads((session / "enrollment/activation.json").read_bytes())["phase"],
        )
    record_property("adapter", command)
    record_property("revision", os.environ.get("GITHUB_SHA", "local"))


def check_spent_attempt(session, wire, monkeypatch, capsys):
    """Separate the permitted first dispatch from the protected recovery attempt."""
    args = ["deliver-seaweedfs", str(session)]
    assert main(args) == 1
    lost = capsys.readouterr()
    assert (
        not lost.out
        and "[checkout-access]: create unacknowledged; use read-only recovery"
        in lost.err
    )
    assert wire.writes == ["PATCH", "POST"] and wire.claim["immutable"] is True
    assert wire.claim_reads == 1
    original = deepcopy(wire.claim)
    with read_only(session, monkeypatch, recorded_proxy=True):
        assert main(args) == 1
        held = capsys.readouterr()
        assert (
            not held.out
            and "[checkout-access]: attempt unavailable, spent or outside approved scope"
            in held.err
        )
    assert wire.claim_reads == 2 and wire.claim == original
    assert wire.writes == ["PATCH", "POST"]


def exercise_sync(session, wire, args, capsys, record_property):
    row = server_row(session, capsys)
    key = ec.generate_private_key(ec.SECP256R1())
    enroll_keys(session / "enrollment", [(row, key)])
    assert main(args) == 1 and not wire.writes
    install_claim(session, row, key)
    capsys.readouterr()
    binding = session / "enrollment/activation.json"
    approval = check_authority(binding, wire, args, capsys, record_property)
    check_enrollment(session, wire, args, capsys)
    assert main(args) == 1
    assert wire.writes == ["PATCH"], capsys.readouterr().err
    assert main(args) == 1
    app = wire.apps["perfeng-checkout-439-" + args[0][5:]]
    # Even loss of Argo operation state cannot re-arm a spent local attempt.
    operation = app.pop("operation")
    assert main(args) == 1
    assert "original foundation sync attempt" in capsys.readouterr().err
    assert wire.writes == ["PATCH"]
    app["operation"] = operation
    check_original(app, wire, args, capsys)
    before = len(wire.patches)
    check_drift(binding, approval, wire, args, capsys)
    record_property("drift_patches", len(wire.patches) - before)
    assert main(args) == 0, capsys.readouterr().err
    result = json.loads(capsys.readouterr().out)
    assert result == {
        "application": app["metadata"]["name"],
        "status": "already complete",
    }
    record_property("recovery", result["status"])
    assert wire.writes == ["PATCH"]


def check_authority(binding, wire, args, capsys, record_property):
    approval = dict(json.loads(binding.read_bytes()), spec=SCOPE)
    binding.write_text(json.dumps(approval))
    refuse_project(binding, wire, args, capsys)
    record_property("root_patches", wire.writes.count("PATCH"))
    approval["phase"] = "foundations"
    binding.write_text(json.dumps(approval))
    wire.project["metadata"]["uid"] = "private-replacement"
    refuse_project(binding, wire, args, capsys)
    record_property("replacement_patches", wire.writes.count("PATCH"))
    wire.project = project()
    return approval


def refuse_project(binding, wire, args, capsys):
    before = binding.read_bytes()
    writes = list(wire.writes)
    assert main(args) == 1
    result = capsys.readouterr()
    assert wire.writes == writes
    assert not result.out and "private-" not in result.err
    assert "[checkout-access]" in result.err
    assert "Infrastructure: reconcile the foundations AppProject" in result.err
    assert binding.read_bytes() == before


def drift_cases(approval):
    yield approval, None
    yield approval, dict(project(), apiVersion="private-foreign/v1")
    invalid = project()
    invalid["metadata"]["uid"] = True
    yield dict(approval, projectUid=True), invalid
    for field, value in (
        ("uid", "private-replacement"),
        ("name", "private-foreign"),
        ("namespace", "private-foreign"),
        ("ownerReferences", [{"uid": "private-owner"}]),
        ("deletionTimestamp", "2026-01-01T00:00:00Z"),
    ):
        observed = project()
        observed["metadata"][field] = value
        yield approval, observed
    for field, value in (
        ("sourceRepos", "private-source"),
        ("destinations", {"namespace": "private-other", "server": "*"}),
        ("namespaceResourceWhitelist", {"group": "", "kind": "Secret"}),
        ("roles", {"name": "private-role"}),
    ):
        observed = project()
        observed["spec"].setdefault(field, []).append(value)
        yield approval, observed
    yield dict(approval, phase="root"), project()
    broader = dict(approval, spec={**SCOPE, "sourceRepos": ["*"]})
    yield broader, project()
    # Agreement between Infrastructure and live state cannot expand the release.
    yield broader, dict(project(), spec=deepcopy(broader["spec"]))


def check_drift(binding, approval, wire, args, capsys):
    """Check recovery of the completed app and dispatch of its untouched peer."""
    peer = "sync-seaweedfs" if args[0] == "sync-postgres" else "sync-postgres"
    for enrolled, observed in drift_cases(approval):
        binding.write_text(json.dumps(enrolled))
        wire.project = observed
        refuse_project(binding, wire, args, capsys)
        refuse_project(binding, wire, [peer, args[1]], capsys)
    binding.write_text(json.dumps(approval))
    wire.project = project()
    if peer == "sync-seaweedfs":
        # This isolated enrollment lacks the forward required for final readiness.
        assert main([peer, args[1]]) == 1
        assert "loopback forward" in capsys.readouterr().err
        assert wire.writes == ["PATCH"]


def check_original(app, wire, args, capsys):
    session = Path(args[1])
    status = app["status"]
    status["sync"]["status"] = "Synced"
    status["health"] = {"status": "Healthy"}
    start = "2026-12-21T11:00:00Z"
    status["history"] = [
        dict(id=0, deployStartedAt=start, revision=status["sync"]["revision"])
    ]
    status["operationState"] = dict(
        startedAt=start,
        operation=app.pop("operation"),
        phase="Succeeded",
        syncResult=dict(revision=status["sync"]["revision"]),
    )
    capsys.readouterr()
    before = len(wire.patches)
    operation = status["operationState"]["operation"]
    grant = json.loads((session / "enrollment/foundations.json").read_bytes())
    original = operation["info"]
    assert original == [
        dict(
            name="foundation-attempt",
            value=grant["syncAttempts"][app["metadata"]["name"]],
        )
    ]
    operation["info"] = [{"name": "foundation-attempt", "value": str(uuid4())}]
    assert main(args) == 1
    assert "original foundation sync" in capsys.readouterr().err
    assert not (session / "foundations/readiness.json").exists()
    assert len(wire.patches) == before
    operation["info"] = original
    status["history"][0]["id"] = 1
    assert main(args) == 1
    assert "original foundation sync" in capsys.readouterr().err
    assert len(wire.patches) == before
    status["history"][0]["id"] = 0


def check_enrollment(session, wire, args, capsys):
    path = session / "enrollment/foundations.json"
    original = path.read_bytes()
    grant = json.loads(original)
    attempts = grant.pop("syncAttempts")
    for value in (
        None,
        dict.fromkeys(APPS, "invalid"),
        dict.fromkeys(APPS, attempts[APPS[0]]),
    ):
        if value is not None:
            grant["syncAttempts"] = value
        path.write_text(json.dumps(grant))
        assert main(args) == 1
        assert "original foundation sync" in capsys.readouterr().err
        assert not wire.writes and not list((session / "foundations").glob("*.attempt"))
    for field, invalid in (
        ("applications", []),
        ("applications", {}),
        ("syncUid", ["private-error"]),
        ("targetUid", None),
    ):
        path.write_text(json.dumps({**json.loads(original), field: invalid}))
        assert main(args) == 1
        capture = capsys.readouterr()
        assert "[invalid-input]" in capture.err and not capture.out
        assert "private-error" not in capture.err
        assert not wire.writes and not list((session / "foundations").glob("*.attempt"))
    path.write_bytes(original)


@pytest.mark.parametrize("checkout", [selection], indirect=True)
@pytest.mark.parametrize("command", ["sync-postgres", "sync-seaweedfs"])
@pytest.mark.parametrize(
    "case",
    [
        "ack",
        "exit",
        "timeout",
        "denied",
        "absent",
        "pending",
        "conflict",
        "unreadable",
        "malformed",
        "bad-result",
        "internal-type",
        "internal-index",
        "internal-attribute",
    ],
)
def test_sync_reply(checkout, command, case, monkeypatch, capsys):
    session, wire = enrolled_foundations(checkout, monkeypatch)
    row = server_row(session, capsys)
    key = ec.generate_private_key(ec.SECP256R1())
    enroll_keys(session / "enrollment", [(row, key)])
    install_claim(session, row, key)
    binding = session / "enrollment/activation.json"
    binding.write_text(
        json.dumps(
            dict(json.loads(binding.read_bytes()), spec=SCOPE, phase="foundations")
        )
    )
    name = "perfeng-checkout-439-" + command.removeprefix("sync-")
    evidence = SyncReply(session, wire, name, case)
    monkeypatch.setattr(subprocess, "run", evidence)
    args = [command, str(session)]
    capsys.readouterr()
    with monkeypatch.context() as patch:
        if case.startswith("internal-"):
            inject_defect(patch, evidence, case)
        code = main(args)
    response = capsys.readouterr()
    assert evidence.reads == 1
    check_reply(case, name, code, response)
    evidence.restart()
    assert main(args) == (1 if case in ("denied", "absent", "conflict") else 0)
    assert evidence.requests == [evidence.marker.read_bytes()]
    assert evidence.effects == int(case not in ("denied", "absent"))
    assert not wire.writes and not (session / "foundations/readiness.json").exists()


def inject_defect(patch, evidence, case):
    # The retained attempt is checked only after parsing the observed Application.
    original = Path.is_file
    error = {
        "internal-type": TypeError,
        "internal-index": IndexError,
        "internal-attribute": AttributeError,
    }[case]

    def fail(path, **kwargs):
        if path == evidence.marker and evidence.reads:
            raise error("private-error")
        return original(path, **kwargs)

    patch.setattr(Path, "is_file", fail)


def check_reply(case, name, code, response):
    if case in ("ack", "exit", "timeout"):
        assert code == 0, response.err
        expected = "submitted" if case == "ack" else "unacknowledged"
        assert json.loads(response.out) == dict(application=name, status=expected)
    elif case.startswith("internal-"):
        assert code == 1 and not response.out
        assert "[foundation-internal]" in response.err and "Deploy" in response.err
        assert "do not resubmit" in response.err and "private-error" not in response.err
        assert "PATCH audit" not in response.err
    else:
        assert code == 1 and not response.out
        assert "[checkout-access]" in response.err and "Infrastructure" in response.err
        assert "do not resubmit" in response.err and "private-error" not in response.err
