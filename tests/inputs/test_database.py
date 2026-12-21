"""Exercise the installed Database path with a recording Kubernetes endpoint."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from acquisition_wire import certificate
from activation.session import session_for
from activation.stage import (
    Destination,
    consumer,
    input_row,
    recording_processes,
    staged_release,
)
from handoff.installer import main
from .observer import UID, reconciled_graph

AUTH = "perfeng-postgres-auth"
TLS = "perfeng-checkout-439-postgres-server-tls"
pytestmark = pytest.mark.integration


def database():
    value = staged_release()
    for name, keys in [(AUTH, ["password"]), (TLS, ["tls.crt", "tls.key"])]:
        value.graph.append(
            consumer(
                name, "foundations", [("secretRef", {"name": name})], value.revision
            )
        )
        value.deliveries["inputs"].append(
            input_row(name, "Secret", "Database", source="external")
        )
        value.deliveries["contracts"].append(
            {**value.deliveries["contracts"][-1], "name": name, "keys": keys}
        )
    return value


class Writer:
    def __init__(self, patch):
        self.api = Destination()
        self.api.cluster_uid = UID
        recording_processes(patch, self.api)
        self.original = subprocess.run
        self.writes = []
        self.failure = ""
        patch.setattr(subprocess, "run", self.run)

    def run(self, argv, **kwargs):
        if argv[0] != "kubectl" or argv[6] == "config":
            return self.original(argv, **kwargs)
        token = json.loads(Path(argv[2]).read_bytes())["users"][0]["user"]["token"]
        if argv[6] == "auth":
            actor = "db-writer" if token == "creator-token" else "stage-observer"
            doc = {
                "status": {
                    "userInfo": {
                        "username": "system:serviceaccount:perf-platform:" + actor,
                        "uid": "observer-uid" if token == "test-token" else "db-uid",
                    }
                }
            }
        elif argv[6] == "get" and argv[7] == "namespaces":
            doc = {"kind": "Namespace", "metadata": {"name": "kube-system", "uid": UID}}
        elif argv[6:8] == ["get", "applications.argoproj.io"]:
            doc = self.apps[argv[8]]
        elif argv[6] == "create":
            assert token == "creator-token"
            doc = json.loads(kwargs["input"])
            assert doc["immutable"] and doc["metadata"]["namespace"] == "perf-platform"
            self.writes.append(doc)
            doc["metadata"].update(uid="created", resourceVersion="9")
            if self.failure == "lost":
                raise subprocess.TimeoutExpired(argv, 12)
        else:
            assert argv[6:8] == ["get", "secret"]
            doc = self.writes[-1]
            if self.failure == "foreign":
                doc["metadata"]["uid"] = "different"
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(doc).encode())


@pytest.fixture
def recorded(monkeypatch, capsys):
    return monkeypatch, capsys


@pytest.mark.parametrize("item", ["password", "tls"])
@pytest.mark.parametrize("checkout", [database], indirect=True)
@pytest.mark.parametrize(
    "fault", ["lost", "foreign", "success", "wrong-writer", "present"]
)
def test_database_resume(checkout, recorded, record_property, fault, item):
    monkeypatch, capsys = recorded
    session = session_for(checkout, UID)
    directory = session / "database"
    directory.mkdir(mode=0o700)
    (directory / "password").write_bytes(b"private-input")
    (directory / "writer.kubeconfig").write_bytes(
        (session / "activation/creator.kubeconfig").read_bytes()
    )
    (session / "enrollment/database-writer.uid").write_text(
        "wrong" if fault == "wrong-writer" else "db-uid"
    )
    if item == "tls":
        pem = certificate(
            directory, names="DNS:postgres.perf-platform.svc.cluster.local"
        ).read_bytes()
        key, cert = pem.split(b"-----BEGIN CERTIFICATE-----")
        (directory / "tls.key").write_bytes(key)
        for file in ("tls.crt", "ca.crt"):
            (directory / file).write_bytes(b"-----BEGIN CERTIFICATE-----" + cert)
    writer = Writer(monkeypatch)
    writer.apps = reconciled_graph(session, checkout[1])
    writer.failure = fault
    name = TLS if item == "tls" else AUTH
    if fault == "present":
        writer.api.objects[name] = ("secrets", "foreign")
        writer.api.versions[name] = "9"
    args = ["deliver-postgres-" + item, str(session)]
    assert main(args) == int(fault != "success")
    assert main(args) == 1
    assert len(writer.writes) == int(fault not in ("wrong-writer", "present"))
    output = capsys.readouterr()
    assert "private-input" not in output.out + output.err
    if fault == "success":
        assert (directory / (item + ".receipt")).read_text().split() == ["created", "9"]
    record_property("adapter", args[0])
    record_property("revision", os.environ.get("GITHUB_SHA", "local"))
