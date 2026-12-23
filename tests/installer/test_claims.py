"""Inject faults after the installed sender has constructed its conditional PATCH."""

from copy import deepcopy
import json
import subprocess
from types import SimpleNamespace

import pytest

from activation.stage import Destination
from handoff.dispatch import send_claimed
from handoff.errors import Refused
from installer.services import Services
from preparation.wire import WRITERS


@pytest.fixture(params=["e3-server-dispatch", "database-roles-dispatch"])
def sender(request, tmp_path, monkeypatch):
    cluster = SimpleNamespace(
        api=Destination(), resources={}, root={"metadata": {"name": "root"}}
    )
    api = Services(cluster, tmp_path, "digest", None, "immediate")
    storage = request.param == "e3-server-dispatch"
    roles = WRITERS["database-roles"].token
    token, other = ("storage", roles) if storage else (roles, "storage")
    name = request.param
    api.enroll_claim(token, name, "original", "4", dict(attempt="approved"))
    api.secrets["earlier"] = {"immutable": True}
    config = tmp_path / "writer"

    def credentials(value):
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

    credentials(token)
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
                credentials(other)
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
