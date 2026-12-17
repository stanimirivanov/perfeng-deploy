"""One effect, native admission and independent metadata recovery on disposable kind."""

from base64 import b64encode
from contextlib import contextmanager
from dataclasses import replace
import json
import socket
import time
import subprocess
from uuid import uuid4

import pytest

from checkout_fixtures import REPO
from .support import kubernetes_api, require_denial, wait_policy
from .audit import events

NS = "perf-platform"
NAME = "perfeng-s3-server-auth-v3"
WRITER = "perfeng-e3-secret-writer"
POLICY = "e3-first-create"
PATH = f"/api/v1/namespaces/{NS}/secrets"


def identity(target, tmp, actor):
    target.run("-n", NS, "create", "sa", actor)
    selected = replace(
        target, kubeconfig=target.actor_config(tmp, actor, duration="10m", namespace=NS)
    )
    user = selected.obj("auth", "whoami")["status"]["userInfo"]
    assert user["username"] == f"system:serviceaccount:{NS}:{actor}"
    return selected, user


def setup(target, tmp):
    target.run("create", "namespace", NS)
    return enroll_storage(target, tmp)


def enroll_storage(target, tmp, *, version="e3-131-fixture-v1"):
    writer, user = identity(target, tmp, WRITER)
    control, _ = identity(target, tmp, "e3-control")
    observer, _ = identity(target, tmp, "e3-observer")
    attempt = {
        "actor": user["username"],
        "actorUID": user["uid"],
        "attempt": str(uuid4()),
        "secretName": NAME,
        "secretKey": "s3.json",
        "packageVersion": version,
    }
    parameter = dict(
        apiVersion="v1",
        kind="ConfigMap",
        metadata=dict(name=POLICY, namespace=NS),
        immutable=True,
        data=attempt,
    )
    target.run("create", "-f", "-", data=json.dumps(parameter).encode())
    target.run("create", "-f", REPO / "qualification/e3/first-create-policy.yaml")
    wait_policy(target, POLICY)
    wait_for_denial(target, attempt)
    target.run(
        "-n",
        NS,
        "create",
        "role",
        "first-create",
        "--verb=create",
        "--resource=secrets",
    )
    for actor in (WRITER, "e3-control"):
        target.run(
            "-n",
            NS,
            "create",
            "rolebinding",
            actor,
            "--role=first-create",
            f"--serviceaccount={NS}:{actor}",
        )
    target.run(
        "-n",
        NS,
        "create",
        "role",
        "observe",
        "--verb=get",
        "--resource=secrets",
        f"--resource-name={NAME}",
    )
    target.run(
        "-n",
        NS,
        "create",
        "rolebinding",
        "observe",
        "--role=observe",
        f"--serviceaccount={NS}:e3-observer",
    )
    return writer, control, observer, attempt


PROBE = PATH + "?dryRun=All&fieldManager=first-create-readiness"


def wait_for_denial(target, attempt):
    """The API can observe the policy generation before enforcing the binding."""
    deadline = time.monotonic() + 30
    with kubernetes_api(target, extra_routes=[PATH]) as api:
        while True:
            result = api.request("POST", PROBE, "application/json", request(attempt))
            if result[0] != 201:
                require_denial(result, "pre-grant first CREATE", policy=POLICY)
                return
            if time.monotonic() >= deadline:
                pytest.fail(
                    "first CREATE binding never enforced its denial", pytrace=False
                )
            time.sleep(0.25)


def request(attempt):
    fixture = json.dumps(
        {
            "identities": [
                {
                    "name": "synthetic",
                    "credentials": [
                        {"accessKey": "fixture", "secretKey": str(uuid4())}
                    ],
                }
            ]
        }
    ).encode()
    return dict(
        apiVersion="v1",
        kind="Secret",
        type="Opaque",
        immutable=True,
        metadata={
            "namespace": NS,
            "name": NAME,
            "annotations": {"perfeng.io/attempt": attempt["attempt"]},
        },
        data={"s3.json": b64encode(fixture).decode()},
    )


def observe(observer):
    """Request only metadata in a fresh authenticated client session."""
    with kubernetes_api(observer, extra_routes=[PATH + "/" + NAME]) as api:
        code, result = api.request(
            "GET",
            PATH + "/" + NAME,
            "application/json",
            None,
            accept="application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1",
        )
    if code == 404:
        assert result["reason"] == "NotFound" and result["details"]["name"] == NAME
        return None
    if code != 200 or set(result) != {"apiVersion", "kind", "metadata"}:
        pytest.fail(
            "named metadata read refused or returned unexpected representation",
            pytrace=False,
        )
    assert result["kind"] == "PartialObjectMetadata"
    return result["metadata"]


def check_denials(writer, control, body):
    for actor, name in ((control, NAME), (writer, "e3-unselected")):
        obj = {**body, "metadata": {**body["metadata"], "name": name}}
        with kubernetes_api(actor, extra_routes=[PATH]) as api:
            reply = api.request("POST", PATH + "?dryRun=All", "application/json", obj)
            require_denial(reply, "E3 first CREATE", policy=POLICY)
    assert (
        writer.run(
            "auth", "can-i", "update", "secrets", "-n", NS, check=False
        ).returncode
        == 1
    )


@contextmanager
def paused_writer(writer):
    """Open the old writer before withdrawal and withhold request bytes until release."""
    process = subprocess.Popen(
        writer.command("create", "--raw", PATH, "-f", "-"),
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        yield process
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=10)


def secret_creates(target, tools):
    return [
        e
        for e in events(target, tools)
        if e["stage"] == "ResponseComplete"
        and e["requestURI"] != PROBE
        and e.get("objectRef", {}).get("resource") == "secrets"
        and e["objectRef"].get("namespace") == NS
        and e["verb"] == "create"
    ]


def reconcile(metadata, audit, attempt):
    """Match the independent audit and observation; missing attribution holds recovery."""
    if (
        metadata is None
        or metadata.get("annotations", {}).get("perfeng.io/attempt")
        != attempt["attempt"]
    ):
        return None
    accepted = [e for e in audit if e["responseStatus"]["code"] == 201]
    if len(accepted) != 1:
        return None
    event = accepted[0]
    if (
        event["objectRef"].get("name"),
        event["user"]["uid"],
        event["annotations"].get(POLICY + "/attempt"),
    ) != (NAME, attempt["actorUID"], attempt["attempt"]):
        return None
    return metadata["uid"], metadata["resourceVersion"]


def withdraw(target, writer, paused, body):
    target.run("-n", NS, "delete", "rolebinding", WRITER)
    denied = writer.run("auth", "can-i", "create", "secrets", "-n", NS, check=False)
    assert denied.returncode == 1 and denied.stdout.strip() == b"no"
    _, err = paused.communicate(json.dumps(body).encode(), timeout=20)
    assert paused.returncode and (b"Forbidden" in err or b"AlreadyExists" in err)
    fresh = writer.run(
        "create", "--raw", PATH, "-f", "-", data=json.dumps(body).encode(), check=False
    )
    assert fresh.returncode and b"Forbidden" in fresh.stderr


def lose_acknowledgement(writer, body):
    # The relay submits the caller's bytes and witnesses the API receipt. Close
    # the return channel before the caller can receive any acknowledgement.
    caller, relay = socket.socketpair()
    with caller, relay:
        caller.sendall(json.dumps(body).encode())
        caller.shutdown(socket.SHUT_WR)
        with relay.makefile("rb") as stream:
            sent = stream.read()
        receipt = (
            writer.run(
                "-n",
                NS,
                "create",
                "-f",
                "-",
                "-o",
                'jsonpath={.metadata.uid}{" "}{.metadata.resourceVersion}',
                data=sent,
            )
            .stdout.decode()
            .split()
        )
        relay.shutdown(socket.SHUT_WR)
        assert caller.recv(1) == b""
    return receipt
