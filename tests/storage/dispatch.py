"""Synthetic stage and API evidence for the disposable first create."""

from base64 import b64encode
from copy import deepcopy
import json
import subprocess
import sys
import pytest

NS = "perf-platform"
CONTEXT = "kind-perfeng-storage19-disposable"
PRIVATE = '{"identities":[{"name":"private-canary"}]}'


def write(path, doc):
    path.write_text(json.dumps(doc))
    return str(path)


@pytest.fixture
def case(tmp_path):
    scope = dict(
        descriptor="descriptor",
        targetUid="target",
        requirementDigest="requirement",
        namespace=NS,
        secretName="perfeng-s3-server-auth-v3",
        secretKey="s3.json",
    )
    parameter = dict(
        actor="writer",
        actorUID="writer-uid",
        attempt="attempt",
        packageVersion="version",
        secretName="perfeng-s3-server-auth-v3",
        secretKey="s3.json",
    )
    claim = dict(
        metadata=dict(
            name="e3-server-dispatch", namespace=NS, uid="claim", resourceVersion="1"
        ),
        immutable=True,
        data={**parameter, **scope},
    )
    req = dict(
        namespace=NS,
        name="perfeng-s3-server-auth-v3",
        kind="Secret",
        role="Storage and Operations",
        stage="foundations",
        keys=["s3.json"],
        wholeObject=False,
        optional=False,
        consumers=[{"kind": "StatefulSet", "name": "seaweedfs"}],
    )
    identity = {"uid": "original", "resourceVersion": "4"}
    row = dict(
        requirementDigest="requirement",
        requirement=req,
        evidenceScope={"object": identity},
        evidenceJWT={"iss": "owner"},
        status="blocked",
        remediation="required object absent; follow the released owner procedure",
    )
    report = dict(
        descriptor="descriptor", targetUid="target", stage="foundations", rows=[row]
    )
    package = dict(scope=scope, packageVersion="version", files={"s3.json": PRIVATE})
    obj = dict(
        kind="Secret",
        type="Opaque",
        immutable=True,
        metadata={
            **identity,
            "name": "perfeng-s3-server-auth-v3",
            "namespace": NS,
            "annotations": {"perfeng.io/attempt": "attempt"},
        },
        data={"s3.json": b64encode(PRIVATE.encode()).decode()},
    )
    return dict(claim=claim, stage=report, package=package, obj=obj)


def audit_events():
    def event(resource, name, verb, stage, code):
        return dict(
            auditID=name + verb,
            objectRef=dict(resource=resource, namespace=NS, name=name),
            verb=verb,
            stage=stage,
            user=dict(uid="writer-uid", username="writer"),
            responseStatus={"code": code},
            stageTimestamp="02",
            requestReceivedTimestamp="03",
            requestURI="/api/v1/namespaces/perf-platform/secrets",
            annotations={"e3-first-create/attempt": "attempt"},
        )

    return [
        event("configmaps", "e3-server-dispatch", "create", "ResponseComplete", 201),
        event("configmaps", "e3-server-dispatch", "patch", "ResponseComplete", 200),
        event("secrets", "perfeng-s3-server-auth-v3", "create", "RequestReceived", 0),
        event(
            "secrets", "perfeng-s3-server-auth-v3", "create", "ResponseComplete", 201
        ),
    ]


def writer_case(tmp, case):
    config = {
        "current-context": CONTEXT,
        "clusters": [
            {
                "name": "local",
                "cluster": {
                    "server": "https://127.0.0.1:1234",
                    "certificate-authority-data": "Y2E=",
                },
            }
        ],
        "contexts": [
            {"name": CONTEXT, "context": {"cluster": "local", "user": "observer"}}
        ],
        "users": [{"user": {"token": "disposable"}}],
    }
    reg = dict(
        context=CONTEXT,
        kubeSystemUid=case["stage"]["targetUid"],
        kubeconfig=write(tmp / "observer", config),
    )
    enroll = tmp / "enrolled"
    (enroll / "first-create").mkdir(parents=True)
    write(
        enroll / "first-create/storage-lab.json",
        {"context": CONTEXT, "kubeSystemUid": reg["kubeSystemUid"]},
    )
    return [
        "create",
        "--registration",
        write(tmp / "registration", reg),
        "--writer",
        write(tmp / "writer", config),
        "--package",
        str(tmp / "package"),
        "--digest",
        "descriptor",
        "--release",
        "unused",
        "--enrollment",
        str(enroll),
        "--evidence",
        "unused",
    ]


def transport_reply(change, case, cmd, kwargs):
    code, result = 0, {}
    if cmd[0] == sys.executable:
        result = case["stage"]
    elif "namespace" in cmd:
        result = {"metadata": {"uid": "other" if change == "foreign-uid" else "target"}}
    elif "whoami" in cmd:
        result = {"status": {"userInfo": {"username": "writer", "uid": "writer-uid"}}}
    elif "e3-first-create" in cmd:
        keys = (
            "actor",
            "actorUID",
            "attempt",
            "packageVersion",
            "secretName",
            "secretKey",
        )
        result = {
            "immutable": True,
            "data": {k: case["claim"]["data"][k] for k in keys},
        }
    elif "patch" in cmd:
        code = int(change == "claim-lost")
        result = deepcopy(case["claim"])
        if change == "claim-mismatch":
            result["metadata"]["uid"] = "other"
    elif "configmap" in cmd:
        result = {**case["claim"], "immutable": change == "spent"}
    elif cmd[0] == "curl":
        assert json.loads(kwargs["input"])["data"] == case["obj"]["data"]
        return subprocess.CompletedProcess(
            cmd, int(change == "reply-lost"), stdout=b"201", stderr=b""
        )
    else:
        pytest.fail("unexpected transport command")
    return subprocess.CompletedProcess(
        cmd, code, stdout=json.dumps(result).encode(), stderr=b""
    )
