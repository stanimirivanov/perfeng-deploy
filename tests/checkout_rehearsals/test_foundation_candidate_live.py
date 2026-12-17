"""Isolated image compatibility test. Never issue an installer receipt or stage verdict."""

from base64 import b64decode, b64encode
import json
import os
from pathlib import Path

import pytest

from handoff.oci_release import verified_root
from storage.delivery import Sops, Package
from .audit import check_server
from .foundation import register, APPS, postgres_tls, ready, requests, sync_identity
from .postgres_inputs import AUTH, TLS, lab_identities, owner_environment
from .server_input import (
    NAME,
    NS,
    WRITER,
    check_denials,
    enroll_storage,
    lose_acknowledgement,
    observe,
    reconcile,
    request,
    secret_creates,
)

pytestmark = pytest.mark.integration
# Content qualification of this reviewed 4.58 build only.
CANDIDATE = "sha256:6491ab12a24ff862e294067df82b9bc711189fd3ecba3c050df670fa05ababa9"
PROFILE = Path(__file__).parent / "kind/storage-dispatch-audit.yaml"


def database(target, tmp):
    writer, observer = lab_identities(target, tmp)
    owner_environment(tmp, writer)
    expected = {}
    for name, kind, keys in [
        (TLS, "kubernetes.io/tls", ["tls.key", "tls.crt"]),
        (AUTH, "Opaque", ["password"]),
    ]:
        data = {
            k: b64encode((tmp / "database" / k).read_bytes()).decode() for k in keys
        }
        secret = dict(
            apiVersion="v1",
            kind="Secret",
            metadata=dict(name=name, namespace=NS),
            immutable=True,
            type=kind,
            data=data,
        )
        writer.run("create", "-f", "-", data=json.dumps(secret).encode())
        expected[name] = data
    target.run("-n", NS, "delete", "rolebinding", "lab-first-create")
    assert (
        writer.run(
            "auth", "can-i", "create", "secrets", "-n", NS, check=False
        ).returncode
        == 1
    )
    return observer, expected


def server(lab, tmp, digest):
    target, tools = lab
    writer, control, observer, attempt = enroll_storage(target, tmp, version="v1")
    body = request(attempt)
    check_denials(writer, control, body)
    target.run("-n", NS, "delete", "rolebinding", "e3-control")
    assert observe(observer) is None
    for channel in ("source", "backup"):
        (tmp / channel).mkdir(mode=0o700)
    source = Sops(tmp)
    source.publish(
        Package("v1", target.cluster_uid(), b64decode(body["data"]["s3.json"]), digest)
    )
    del source.signer
    selected = source.fetch("v1")
    body["data"]["s3.json"] = b64encode(selected.body).decode()
    witness = lose_acknowledgement(writer, body)
    target.run("-n", NS, "delete", "rolebinding", WRITER)
    assert (
        writer.run(
            "auth", "can-i", "create", "secrets", "-n", NS, check=False
        ).returncode
        == 1
    )
    (tmp / "source").rename(tmp / "offline")
    (tmp / "operator").unlink()
    if source.fetch("v1", "recovery", "backup") != selected:
        pytest.fail("independent Storage copy differs", pytrace=False)
    audit = [
        e
        for e in secret_creates(target, tools)
        if e["user"]["uid"] == attempt["actorUID"]
    ]
    assert all(
        e["level"] == "Metadata"
        and "requestObject" not in e
        and "responseObject" not in e
        for e in audit
    )
    original = reconcile(observe(observer), audit, attempt)
    assert original and list(original) == witness
    return body["data"], dict(
        attempt=attempt["attempt"],
        writer=attempt["actorUID"],
        uid=original[0],
        version=original[1],
    )


def identities(observer, expected):
    result = {}
    for name, data in expected.items():
        doc = observer.obj("-n", NS, "get", "secret", name)
        if doc.get("immutable") is not True or doc["data"] != data:
            pytest.fail("disposable input differs", pytrace=False)
        result[name] = [doc["metadata"][k] for k in ("uid", "resourceVersion")]
    return result


def compare(target, app):
    name = app["metadata"]["name"]
    live = target.obj("-n", "argocd", "get", "application", name)
    assert live["spec"] == app["spec"]
    assert not live.get("operation") and not live["status"].get("operationState")
    assert live["status"]["sync"]["revision"] == app["spec"]["source"]["targetRevision"]
    assert live["status"]["sync"]["status"] == "OutOfSync"
    return live["metadata"]


def sync_fixture(target, writer, app, meta):
    revision = app["spec"]["source"]["targetRevision"]
    tests = [
        dict(op="test", path="/metadata/" + k, value=meta[k])
        for k in ("uid", "resourceVersion")
    ]
    operation = {
        "initiatedBy": {"username": "system:serviceaccount:argocd:foundation-sync"},
        "sync": {"revision": revision},
    }
    target.run(
        "-n",
        "argocd",
        "patch",
        "application",
        app["metadata"]["name"],
        "--type=json",
        "--patch-file=/dev/stdin",
        config=writer,
        data=json.dumps(
            [*tests, dict(op="add", path="/operation", value=operation)]
        ).encode(),
    )


def test_candidate_readiness(storage_lab, tmp_path):
    """Use only the dedicated local mirror and a fresh registered lab."""
    if not os.environ.get("PERFENG_CANDIDATE_DIGEST"):
        pytest.skip("isolated candidate not selected")
    target, tools = storage_lab
    directory = Path(os.environ["PERFENG_STORAGE19_LAB"])
    digest = os.environ["PERFENG_CANDIDATE_DIGEST"]
    assert (
        digest == CANDIDATE
        and target.name == "perfeng-storage19-disposable"
        and target.cluster_uid() == os.environ["PERFENG_CANDIDATE_UID"]
    )
    before = check_server(target, tools, profile=PROFILE, directory=directory)
    _, children = verified_root(directory / "layout", digest)
    apps = [a for a in children if a["metadata"]["name"] in APPS]
    assert len(apps) == 2
    register_mirror(target, apps)
    observer, expected = database(target, tmp_path)
    live = identities(observer, expected)
    assert not requests(target, tools)
    expected[NAME], proof = server(storage_lab, tmp_path, digest)
    live[NAME] = [proof["uid"], proof["version"]]
    assert not requests(target, tools)
    (directory / "server-result.json").write_text(json.dumps(proof))
    writer = sync_identity(target, tmp_path)
    observed = []
    for app in apps:
        meta = compare(target, app)
        assert identities(observer, expected) == live
        sync_fixture(target, writer, app, meta)
        observed.append(ready(target, app, meta["uid"]))
    target.run("-n", "argocd", "delete", "rolebinding", "foundation-sync")
    assert len(requests(target, tools)) == 2
    assert before == check_server(target, tools, profile=PROFILE, directory=directory)
    result = dict(
        target=target.cluster_uid(),
        digest=digest,
        workloads=observed,
        postgresTLS=postgres_tls(target, tmp_path),
    )
    (directory / "candidate-ready.json").write_text(json.dumps(result))


def register_mirror(target, apps):
    (node,) = target.obj("get", "nodes")["items"]
    (addr,) = [
        a["address"] for a in node["status"]["addresses"] if a["type"] == "InternalIP"
    ]
    for app in apps:
        app["spec"]["source"]["repoURL"] = f"oci://{addr}:5500/disposable/argo"
    register(target, apps)
    for app in apps:
        target.run(
            "-n",
            "argocd",
            "wait",
            "--for=jsonpath={.status.sync.status}=OutOfSync",
            "application/" + app["metadata"]["name"],
            "--timeout=120s",
            timeout=130,
        )
        compare(target, app)
