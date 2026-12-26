"""Inject faults after the installed sender has constructed its conditional PATCH or single POST."""

from copy import deepcopy
import json
import subprocess
from types import SimpleNamespace

import pytest

from activation.stage import Destination, SERVER
from handoff.dispatch import send_claimed
from handoff.errors import Refused
from installer.services import Services, STORAGE
from preparation.wire import WRITERS


def credentials(config, value):
    config.write_text(
        json.dumps(
            {
                "current-context": "fixture",
                "users": [{"user": {"token": value}}],
                "clusters": [
                    {
                        "cluster": {
                            "server": "https://127.0.0.1:6443",
                            "certificate-authority-data": "Y2E=",
                        }
                    }
                ],
            }
        )
    )


@pytest.fixture
def recorder(tmp_path):
    cluster = SimpleNamespace(
        api=Destination(), resources={}, root={"metadata": {"name": "root"}}
    )
    return Services(cluster, tmp_path, "digest", None, "immediate")


@pytest.fixture(params=["e3-server-dispatch", "database-roles-dispatch"])
def sender(request, tmp_path, monkeypatch, recorder):
    api = recorder
    storage = request.param == "e3-server-dispatch"
    roles = WRITERS["database-roles"].token
    token, other = ("storage", roles) if storage else (roles, "storage")
    name = request.param
    api.enroll_claim(token, name, "original", "4", dict(attempt="approved"))
    api.secrets["earlier"] = {"immutable": True}
    config = tmp_path / "writer"

    credentials(config, token)
    route = (
        "/api/v1/namespaces/perf-platform/secrets"
        if storage
        else "/apis/batch/v1/namespaces/perf-platform/jobs"
    )
    observed = deepcopy(api.claims[name])
    posts = []

    def send(fault="ok"):
        def record(cmd, **kwargs):
            if cmd[0] == "curl":
                posts.append(cmd[-1])
                return subprocess.CompletedProcess(cmd, 0, b"201")
            if fault == "actor":
                credentials(config, other)
            if fault not in {
                "ok",
                "lost",
                "actor",
                "spent",
                "replacement",
                "changed",
                "advanced",
            }:
                corrupt(cmd, fault)
            reply = api.request(cmd, "", {})
            if isinstance(reply, dict) or fault == "lost":
                return subprocess.CompletedProcess(cmd, 1, b"")
            assert json.loads(reply) == api.claims[name]
            return subprocess.CompletedProcess(cmd, 0, reply.encode())

        with monkeypatch.context() as patch:
            patch.setattr(subprocess, "run", record)
            send_claimed(config, "perf-platform", observed, route, b"synthetic")

    return api, name, posts, route, send


def corrupt(cmd, fault):
    index = cmd.index("-p") + 1
    ops = json.loads(cmd[index])
    if fault == "namespace":
        cmd[cmd.index("-n") + 1] = "other"
    elif fault == "name":
        cmd[cmd.index("configmap") + 1] = "unapproved"
    elif fault in ("malformed", "duplicate"):
        cmd[index] = (
            "{"
            if fault == "malformed"
            else json.dumps(ops).replace('{"op":', '{"op": "remove", "op":', 1)
        )
        return
    elif fault == "empty":
        ops = []
    elif fault.startswith("omit"):
        del ops[int(fault[-1])]
    elif fault in ("uid", "version"):
        ops[int(fault == "version")]["value"] = "stale"
    elif fault == "numeric":
        ops[-1]["value"] = 1
    elif fault == "extra":
        ops.append({"op": "remove", "path": "/data"})
    cmd[index] = json.dumps(ops)


@pytest.mark.parametrize(
    "fault",
    [
        "empty",
        "malformed",
        "duplicate",
        "omit0",
        "omit1",
        "omit2",
        "omit3",
        "uid",
        "version",
        "namespace",
        "name",
        "actor",
        "numeric",
        "extra",
        "spent",
        "replacement",
        "advanced",
        "changed",
    ],
)
def test_refused_seal(sender, fault):
    api, name, posts, _, send = sender
    claim = api.claims[name]
    if fault == "spent":
        claim["immutable"] = True
    if fault == "replacement":
        claim["metadata"]["uid"] = "replacement"
    if fault == "advanced":
        claim["metadata"]["resourceVersion"] = "5"
    if fault == "changed":
        claim["data"]["attempt"] = "unapproved"
    before = deepcopy(api.claims)
    with pytest.raises(Refused, match="claim not acknowledged"):
        send(fault)
    assert api.claims == before and not api.patches
    assert len(api.seal_attempts) == 1
    assert api.storage_posts == 0 and not api.creates
    assert not posts and not api.jobs and not api.audit and not api.verifications
    assert api.secrets == {"earlier": {"immutable": True}}


@pytest.mark.parametrize("lost", [False, True])
def test_seal_cannot_be_replayed(sender, lost):
    api, name, posts, route, send = sender
    if lost:
        with pytest.raises(Refused, match="claim not acknowledged"):
            send("lost")
    else:
        send()
    sealed = deepcopy(api.claims[name])
    assert sealed["immutable"] is True and sealed["metadata"]["resourceVersion"] != "4"
    with pytest.raises(Refused, match="claim not acknowledged"):
        send()
    assert api.claims[name] == sealed
    assert api.seal_attempts == [name, name] and api.patches == [name]
    assert posts == ([] if lost else ["https://127.0.0.1:6443" + route])


@pytest.fixture
def storage_sender(tmp_path, monkeypatch, recorder):
    api = recorder
    api.api.objects.pop(SERVER)
    api.secrets["earlier"] = {"immutable": True}
    api.granted = SERVER
    scope = dict(
        attempt="one",
        actor="system:serviceaccount:perf-platform:perfeng-e3-secret-writer",
        actorUID="storage-uid",
        descriptor=api.digest,
        targetUid=api.api.cluster_uid,
        namespace="perf-platform",
        secretName=SERVER,
        secretKey="s3.json",
    )
    api.enroll_storage(scope, "original")
    config = tmp_path / "writer"
    credentials(config, "storage")
    observed = deepcopy(api.claims[STORAGE])

    def send(fault):
        def record(cmd, **kwargs):
            if cmd[0] != "curl":
                reply = api.request(cmd, "", {})
                if isinstance(reply, dict):
                    return subprocess.CompletedProcess(cmd, 1, b"")
                return subprocess.CompletedProcess(cmd, 0, reply.encode())
            reply = recorded_post(
                api, cmd, kwargs["input"].decode(), fault, monkeypatch
            )
            if fault == "lost":
                assert reply == "201"
                return subprocess.CompletedProcess(cmd, 1, b"")
            return subprocess.CompletedProcess(cmd, 0, reply.encode())

        with monkeypatch.context() as patch:
            patch.setattr(subprocess, "run", record)
            send_claimed(
                config,
                "perf-platform",
                observed,
                "/api/v1/namespaces/perf-platform/secrets",
                storage_body().encode(),
            )

    return api, send


def recorded_post(api, cmd, data, fault, monkeypatch):
    with monkeypatch.context() as drift:
        drift.setattr(api, "claims", deepcopy(api.claims))
        if fault == "unproven":
            drift.setattr(api.approvals[STORAGE], "spent", None)
        incoming = cmd.copy()
        disturb_storage(api, incoming, fault)
        if fault == "body":
            data = data.replace("b3JpZ2luYWw=", "b3RoZXI=")
        if fault == "attempt":
            data = data.replace('"one"', '"two"')
        before = deepcopy(api.claims)
        reply = api.request(incoming, data, {})
        assert api.claims == before
    if fault == "replay":
        assert reply == "403"
        assert api.request(cmd, data, {}) == "403"
    return reply


def storage_body():
    manifest = dict(
        apiVersion="v1",
        kind="Secret",
        immutable=True,
        type="Opaque",
        metadata=dict(
            name=SERVER,
            namespace="perf-platform",
            annotations={"perfeng.io/attempt": "one"},
        ),
        data={"s3.json": "b3JpZ2luYWw="},
    )
    return json.dumps(manifest, indent=2, sort_keys=True) + "\n"


def disturb_storage(api, cmd, fault):
    from pathlib import Path

    index = cmd.index("--header")
    if fault in ("missing", "replay"):
        del cmd[index : index + 2]
    elif fault in ("unknown", "roles"):
        token = WRITERS["database-roles"].token if fault == "roles" else "unknown"
        Path(cmd[index + 1][1:]).write_text(f"Authorization: Bearer {token}\n")
    elif fault == "duplicate":
        cmd[index:index] = cmd[index : index + 2]
    elif fault == "destination":
        cmd[-1] = cmd[-1].replace("6443", "6444")
    elif fault == "namespace":
        cmd[-1] = cmd[-1].replace("perf-platform", "other")
    elif fault == "route":
        cmd[-1] += "/other"
    else:
        disturb_claim(api, fault)


def disturb_claim(api, fault):
    claim = api.claims[STORAGE]
    if fault == "absent":
        del api.claims[STORAGE]
    elif fault == "unspent":
        claim["immutable"] = False
    elif fault == "uid":
        claim["metadata"]["uid"] = "replacement"
    elif fault == "scope":
        claim["data"]["attempt"] = "other"
    elif fault == "version":
        claim["metadata"]["resourceVersion"] = "other"


@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "unknown",
        "roles",
        "duplicate",
        "destination",
        "namespace",
        "route",
        "body",
        "attempt",
        "absent",
        "unspent",
        "unproven",
        "uid",
        "scope",
        "version",
    ],
)
def test_storage_denied(storage_sender, fault):
    api, send = storage_sender
    with pytest.raises(Refused, match="create unacknowledged; use read-only recovery"):
        send(fault)
    assert api.seal_attempts == api.patches == [STORAGE]
    assert api.claims[STORAGE] == api.approvals[STORAGE].spent
    assert api.claims[STORAGE]["immutable"] is True
    assert api.storage_posts == api.storage_denials == 1
    assert (
        api.secrets == {"earlier": {"immutable": True}}
        and SERVER not in api.api.objects
    )
    assert not api.creates and not api.syncs and not api.posts and not api.verifications


@pytest.mark.parametrize("lost", [False, True])
def test_storage_original_survives_retry(storage_sender, lost):
    api, send = storage_sender
    if lost:
        with pytest.raises(Refused, match="use read-only recovery"):
            send("lost")
    else:
        send("ok")
    original = deepcopy(api.secrets[SERVER])
    assert original["data"] == {"s3.json": "b3JpZ2luYWw="}
    assert api.api.objects[SERVER] == ("secrets", original["metadata"]["uid"])
    with pytest.raises(Refused, match="claim not acknowledged"):
        send("ok")
    assert api.seal_attempts == [STORAGE, STORAGE] and api.patches == [STORAGE]
    assert api.storage_posts == 1 and api.storage_denials == 0
    assert api.creates == [SERVER] and api.secrets[SERVER] == original


def test_denial_spends_dispatch(storage_sender):
    api, send = storage_sender
    with pytest.raises(Refused, match="use read-only recovery"):
        send("replay")
    assert api.storage_posts == api.storage_denials == 2
    assert not api.creates and api.patches == [STORAGE]
