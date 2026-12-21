"""Installed foundation routes fail closed without an authenticated session."""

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
from handoff.delivery.checkout import approved_checkout
from storage.first_delivery import seal
from .observer import UID


@pytest.mark.parametrize(
    "command", ["deliver-seaweedfs", "sync-postgres", "sync-seaweedfs"]
)
def test_missing_binding(tmp_path, command, capsys):
    tmp_path.chmod(0o700)
    args = [command, str(tmp_path)]
    assert Route.parse(args).effect == "target-write"
    assert main(args) == 1
    assert not capsys.readouterr().out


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
    from copy import deepcopy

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


class Wire:
    def __init__(self, patch):
        self.api = Destination()
        self.api.cluster_uid = UID
        recording_processes(patch, self.api)
        self.original = subprocess.run
        self.writes = []
        self.sync_effects = 0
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
                        "uid": "actor",
                    }
                }
            }
        elif cmd[7] == "namespaces":
            doc = {"kind": "Namespace", "metadata": {"name": "kube-system", "uid": UID}}
        elif cmd[6] == "get":
            doc = self.apps[cmd[8]]
        elif "patch" in cmd:
            self.writes.append("PATCH")
            if "configmap" in cmd:
                self.claim["immutable"] = True
                doc = self.claim
            else:
                app = self.apps[cmd[10]]
                patch = json.loads(kwargs["input"])
                assert [op["value"] for op in patch[:2]] == ["app-uid", "15"]
                app["operation"] = patch[2]["value"]
                self.sync_effects += 1
                raise subprocess.TimeoutExpired(cmd, 12)
        elif "e3-first-create" in cmd:
            doc = {"immutable": True, "data": self.parameter}
        else:
            assert "e3-server-dispatch" in cmd
            doc = self.claim
        return subprocess.CompletedProcess(cmd, 0, json.dumps(doc).encode(), b"")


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
    wire.claim = dict(
        metadata=dict(name="e3-server-dispatch", uid="claim", resourceVersion="9"),
        data={**scope, **wire.parameter},
        immutable=False,
    )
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


def prepare_apps(session, wire, digest):
    checked = approved_checkout(session / "anonymous", digest, session / "enrollment")
    for raw in checked.enrollment.values():
        doc = json.loads(raw)
        name = doc["metadata"]["name"]
        if name in APPS:
            doc["metadata"].update(uid="app-uid", resourceVersion="15")
            doc["status"] = {
                "sync": {
                    "revision": doc["spec"]["source"]["targetRevision"],
                    "status": "OutOfSync",
                }
            }
            wire.apps[name] = doc


def server_row(session, capsys):
    assert main(["preflight", str(session), "--stage", "foundations"]) == 1
    result = json.loads(capsys.readouterr().out)
    return next(row for row in result["rows"] if row["requirement"]["name"] == SERVER)


@pytest.mark.parametrize("checkout", [selection], indirect=True)
@pytest.mark.parametrize(
    "command", ["deliver-seaweedfs", "sync-postgres", "sync-seaweedfs"]
)
def test_resume(checkout, command, monkeypatch, capsys, record_property):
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
    )
    (session / "enrollment/foundations.json").write_text(json.dumps(grant))
    wire = Wire(monkeypatch)
    args = [command, str(session)]
    if command == "deliver-seaweedfs":
        wire.api.objects.clear()
        prepare_storage(
            session, server_row(session, capsys), wire, checkout[1], monkeypatch
        )
        assert main(args) == 1
        error = capsys.readouterr().err
        assert "[checkout-access]" in error and "read-only recovery" in error
        assert main(args) == 1
        assert "spent" in capsys.readouterr().err
        assert wire.writes == ["PATCH", "POST"], capsys.readouterr().err
    else:
        prepare_apps(session, wire, checkout[1])
        exercise_sync(session, wire, args, capsys)
        record_property("patch_requests", wire.writes.count("PATCH"))
        record_property("simulated_effects", wire.sync_effects)
        record_property(
            "project_phase",
            json.loads((session / "enrollment/activation.json").read_bytes())["phase"],
        )
    record_property("adapter", command)
    record_property("revision", os.environ.get("GITHUB_SHA", "local"))


def exercise_sync(session, wire, args, capsys):
    row = server_row(session, capsys)
    key = ec.generate_private_key(ec.SECP256R1())
    enroll_keys(session / "enrollment", [(row, key)])
    assert main(args) == 1 and not wire.writes
    install_claim(session, row, key)
    assert main(args) == 1
    assert wire.writes == ["PATCH"], capsys.readouterr().err
    assert main(args) == 1
    app = wire.apps["perfeng-checkout-439-" + args[0][5:]]
    status = app["status"]
    status["sync"]["status"] = "Synced"
    status["health"] = {"status": "Healthy"}
    status["operationState"] = dict(
        operation=app.pop("operation"),
        phase="Succeeded",
        syncResult=dict(revision=status["sync"]["revision"]),
    )
    assert main(args) == 0, capsys.readouterr().err
    assert wire.writes == ["PATCH"]
