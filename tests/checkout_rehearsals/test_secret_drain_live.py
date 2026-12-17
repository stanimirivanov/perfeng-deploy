"""Audit-stage qualification for a single API server and a permanently retired writer."""

import json
import os
from pathlib import Path
import subprocess
import time
from uuid import uuid4

import pytest
import yaml

from .test_e3_first_create_live import (
    NAME,
    NS,
    PATH,
    POLICY,
    WRITER,
    identity,
    observe,
    paused_writer,
    request,
    setup,
)
from .test_root_sync_live import events

pytestmark = pytest.mark.integration
PROFILE = Path(__file__).parent / "kind" / "secret-drain-audit.yaml"


def check_server(target, tools, *, profile=PROFILE, directory=None):
    pods = target.obj(
        "-n", "kube-system", "get", "pods", "-l", "component=kube-apiserver"
    )
    (pod,) = pods["items"]
    (api,) = pod["spec"]["containers"]
    assert "--audit-log-mode=blocking-strict" in api["command"]
    assert "--audit-policy-file=/etc/kubernetes/perfeng-audit.yaml" in api["command"]
    raw = subprocess.check_output(
        [
            tools.docker,
            "exec",
            target.node,
            "cat",
            "/etc/kubernetes/perfeng-audit.yaml",
        ],
        env=tools.docker_env,
        timeout=10,
    )
    assert yaml.safe_load(raw) == yaml.safe_load(profile.read_bytes())
    (status,) = pod["status"]["containerStatuses"]
    audit_file = (directory or Path(os.environ["PERFENG_DRAIN_LAB"])) / "audit.log"
    assert list(audit_file.parent.glob("audit*.log*")) == [audit_file]
    return status["containerID"], status["restartCount"], audit_file.stat().st_ino


def writer_events(target, tools, uid):
    return [
        e
        for e in events(target, tools)
        if e["user"].get("uid") == uid
        and e["verb"] == "create"
        and e["objectRef"]["resource"] == "secrets"
    ]


def pending(events):
    # Qualify the entire dedicated actor stream, including requests whose body
    # (and hence Secret name) was unavailable at RequestReceived.
    open_ids = set()
    seen = set()
    for e in events:
        key = e["auditID"]
        if e["stage"] == "RequestReceived":
            assert key not in seen
            seen.add(key)
            open_ids.add(key)
        else:
            assert e["stage"] == "ResponseComplete" and key in open_ids
            open_ids.remove(key)
            assert e["responseStatus"]["code"] in (201, 403, 409)
    return open_ids


def can_create(actor):
    result = actor.run("auth", "can-i", "create", "secrets", "-n", NS, check=False)
    assert (result.returncode, result.stdout.strip()) in ((0, b"yes"), (1, b"no"))
    return result.returncode == 0


def test_withdrawal_waits_for_each_inflight_request(drain_lab, tmp_path):
    target, tools = drain_lab
    incarnation = check_server(target, tools)
    old, _, observer, attempt = setup(target, tmp_path)
    successor, successor_user = identity(target, tmp_path, "e3-successor")
    uid = attempt["actorUID"]
    assert not writer_events(target, tools, uid)
    assert observe(observer) is None and not can_create(successor)
    before, middle, created = exercise_inflight(
        drain_lab, old, successor, observer, attempt
    )
    after = writer_events(target, tools, uid)
    assert middle[: len(before)] == before and after[: len(middle)] == middle
    assert not pending(after)
    terminal = [e for e in after if e["stage"] == "ResponseComplete"]
    assert [e["responseStatus"]["code"] for e in terminal] == [403, 201, 409]
    for e in terminal[1:]:
        assert e["objectRef"]["namespace"] == NS and e["objectRef"]["name"] == NAME
        assert e["annotations"][POLICY + "/attempt"] == attempt["attempt"]
    final = observe(observer)
    assert final and (created["uid"], created["resourceVersion"]) == (
        final["uid"],
        final["resourceVersion"],
    )
    assert check_server(target, tools) == incarnation and not can_create(old)

    selected = enroll_successor(target, successor_user)
    assert can_create(successor) and not can_create(old)
    probe = check_successor(drain_lab, successor, selected, observer, final)
    report = {
        "successorDryRun": probe,
        "clusterUID": target.cluster_uid(),
        "server": incarnation,
        "formerWriterUID": uid,
        "successorUID": successor_user["uid"],
        "secretUID": final["uid"],
        "resourceVersion": final["resourceVersion"],
        "pending": [len(pending(stream)) for stream in (before, middle, after)],
        "audit": [
            [e["auditID"], e["stage"], e.get("responseStatus", {}).get("code")]
            for e in after
        ],
    }
    (Path(os.environ["PERFENG_DRAIN_LAB"]) / "result.json").write_text(
        json.dumps(report, indent=2)
    )


def enroll_successor(target, successor_user):
    # Replace the immutable parameter via a new reference; grant the successor
    # only after the terminal outcomes and original object are reconciled.
    parameter = target.obj("-n", NS, "get", "cm", POLICY)
    selected = {
        **parameter["data"],
        "attempt": str(uuid4()),
        "actor": successor_user["username"],
        "actorUID": successor_user["uid"],
    }
    target.run(
        "create",
        "-f",
        "-",
        data=json.dumps(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "e3-successor", "namespace": NS},
                "immutable": True,
                "data": selected,
            }
        ).encode(),
    )
    target.run(
        "patch",
        "validatingadmissionpolicybinding",
        POLICY,
        "--type=json",
        "-p",
        json.dumps(
            [{"op": "replace", "path": "/spec/paramRef/name", "value": "e3-successor"}]
        ),
    )
    target.run(
        "-n",
        NS,
        "create",
        "rolebinding",
        "e3-successor",
        "--role=first-create",
        f"--serviceaccount={NS}:e3-successor",
    )
    return selected


def check_successor(drain_lab, successor, selected, observer, original):
    target, tools = drain_lab
    # Admission and RBAC informers may observe the reviewed updates at different
    # times. Only a dry-run may be repeated while the old admission rule denies.
    deadline = time.monotonic() + 10
    body = json.dumps(request(selected)).encode()
    while True:
        reply = successor.run(
            "create", "--raw", PATH + "?dryRun=All", "-f", "-", data=body, check=False
        )
        assert reply.returncode
        if b"AlreadyExists" in reply.stderr:
            break
        assert b"E3 first create requires the enrolled writer" in reply.stderr
        assert time.monotonic() < deadline, "successor admission failed to converge"
        time.sleep(0.1)
    event = writer_events(target, tools, selected["actorUID"])[-1]
    assert (
        event["stage"] == "ResponseComplete" and event["responseStatus"]["code"] == 409
    )
    assert event["annotations"]["authorization.k8s.io/decision"] == "allow"
    assert event["annotations"][POLICY + "/attempt"] == selected["attempt"]
    assert observe(observer) == original
    return event["auditID"]


def exercise_inflight(drain_lab, old, successor, observer, attempt):
    target, tools = drain_lab
    body = json.dumps(request(attempt)).encode()
    uid = attempt["actorUID"]
    with paused_writer(old) as first, paused_writer(old) as second:
        deadline = time.monotonic() + 10
        while len(pending(writer_events(target, tools, uid))) != 2:
            assert time.monotonic() < deadline, (
                "both requests must reach the audit sink"
            )
            time.sleep(0.05)
        target.run("-n", NS, "delete", "rolebinding", WRITER)
        assert not can_create(old)
        fresh = old.run("create", "--raw", PATH, "-f", "-", data=body, check=False)
        assert fresh.returncode and b"Forbidden" in fresh.stderr
        before = writer_events(target, tools, uid)
        assert before[-1]["responseStatus"]["code"] == 403
        assert before[-1]["annotations"]["authorization.k8s.io/decision"] == "forbid"
        assert len(pending(before)) == 2 and not can_create(successor)
        first.communicate(body, timeout=10)
        assert first.returncode == 0
        middle = writer_events(target, tools, uid)
        assert len(pending(middle)) == 1 and not can_create(successor)
        created = observe(observer)
        assert (
            created
            and created["annotations"]["perfeng.io/attempt"] == attempt["attempt"]
        )
        _, err = second.communicate(body, timeout=10)
        assert second.returncode and b"AlreadyExists" in err
    return before, middle, created
