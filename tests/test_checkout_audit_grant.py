"""Conformance at the public disposable grant command and its tool boundaries."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from qualification.e3 import run
from storage.dispatch import case as stage_case

case = stage_case

UID = "9790cb2c-ce68-4673-b19e-a12a0d431c45"
CTX = "kind-perfeng-access70-disposable"


def enroll(tmp_path, change):
    record = dict(
        target="perfeng/access70-disposable",
        clusterName=CTX[5:],
        context=CTX,
        kubeSystemUid=UID,
        kubeconfig="admin",
        dockerHost="unix:///audit-test",
        daemonId="daemon",
        qualification=dict(
            consumer="perfeng-checkout",
            auditPolicySha256=hashlib.sha256(b"policy").hexdigest(),
        ),
    )
    reg = tmp_path / "observer-registration.json"
    reg.write_text(json.dumps({"context": CTX, "kubeSystemUid": UID}))
    enrolled = tmp_path / "first-create"
    enrolled.mkdir()
    if change == "wrong-enrolled-uid":
        record["kubeSystemUid"] = UID[::-1]
    (enrolled / (UID + ".json")).write_text(json.dumps(record))
    return reg


def connection(cmd, change):
    if "view" in cmd:
        return {
            "current-context": CTX,
            "clusters": [
                {
                    "cluster": {
                        "server": "https://127.0.0.1:6443",
                        "certificate-authority-data": "Y2E=",
                    }
                }
            ],
        }
    if "namespace" in cmd:
        return {"metadata": {"uid": UID if change != "wrong-live-uid" else "other"}}
    if "pod" in cmd:
        args = [
            "--audit-policy-file=/etc/kubernetes/qualification-audit-policy.json",
            "--audit-log-path=/var/log/qualification-audit/audit.log",
        ]
        if change != "audit-off":
            args.append("--audit-log-mode=blocking-strict")
        return {
            "items": [
                {
                    "spec": {
                        "nodeName": CTX[5:] + "-control-plane",
                        "containers": [{"command": args}],
                    }
                }
            ]
        }


def authorization(cmd, change):
    if "info" in cmd:
        return b"wrong" if change == "wrong-daemon" else b"daemon"
    if "cat" in cmd:
        return b"other" if change == "wrong-policy" else b"policy"
    if "role" in cmd:
        return {
            "rules": [
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["create"]}
            ]
        }
    if "serviceaccount" in cmd:
        return {"metadata": {"uid": "writer-uid"}}
    if "configmap" in cmd:
        data = {
            "attempt": "attempt",
            "actorUID": "writer-uid",
            "actor": "system:serviceaccount:perf-platform:perfeng-e3-secret-writer",
            "secretKey": "s3.json",
            "secretName": "perfeng-s3-server-auth-v3",
        }
        claim = "e3-server-dispatch" in cmd
        if claim:
            data.update(
                targetUid=UID,
                descriptor="descriptor",
                requirementDigest="requirement",
                namespace="perf-platform",
                secretName="foreign"
                if change == "foreign-secret"
                else "perfeng-s3-server-auth-v3",
            )
        return {"immutable": not claim, "data": data}


def audit_rows(uri, change):
    assert uri
    base = {
        "auditID": "one",
        "level": "Metadata",
        "verb": "create",
        "requestURI": uri,
    }
    rows = [
        {**base, "stage": "RequestReceived"},
        {**base, "stage": "ResponseComplete", "responseStatus": {"code": 201}},
    ]
    if "/perf-platform/" in uri:
        rows[1]["responseStatus"]["code"] = 201 if change == "unenforced" else 422
        rows[1]["annotations"] = {
            "e3-first-create/attempt": "foreign"
            if change == "wrong-attempt"
            else "attempt"
        }
    if change == "stale":
        rows[1]["requestURI"] = "/old"
    if change == "partial":
        rows.pop()
    if change == "body":
        rows[0]["requestObject"] = {}
    if change == "wrong-id":
        rows[1]["auditID"] = "two"
    return b"\n".join(json.dumps(row).encode() for row in rows)


def recording_transport(change, case):
    uri = None
    grants = []
    calls = []

    def result(cmd, **kwargs):
        nonlocal uri
        calls.append(cmd)
        code, data = 0, {}
        if cmd[0] == sys.executable:
            data = {**case["stage"], "targetUid": UID}
        elif "can-i" in cmd:
            code, data = (0, b"yes") if change == "already-authorized" else (1, b"no")
        elif "diff" in cmd:
            assert Path(cmd[-1]).is_file()
            code = int(change == "admission-drift")
        elif any(str(arg).startswith("--raw=") for arg in cmd):
            assert "--request-timeout=8s" in cmd
            uri = next(arg[6:] for arg in cmd if arg.startswith("--raw="))
            if "/perf-platform/" in uri:
                code = int(change != "unenforced")
            assert "dryRun=All" in uri and "data" not in json.loads(kwargs["input"])
        elif "tail" in cmd:
            data = audit_rows(
                uri + ("&timeout=9s" if change == "wrong-timeout" else "&timeout=8s"),
                change,
            )
        elif "rolebinding" in cmd:
            grants.append(cmd)
        else:
            data = connection(cmd, change) or authorization(cmd, change)
            assert data is not None, cmd
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        return subprocess.CompletedProcess(cmd, code, raw, b"")

    return result, grants, calls


@pytest.mark.parametrize(
    "change",
    [
        "pass",
        "wrong-enrolled-uid",
        "wrong-live-uid",
        "audit-off",
        "wrong-policy",
        "wrong-daemon",
        "stale",
        "partial",
        "body",
        "wrong-id",
        "wrong-timeout",
        "wrong-attempt",
        "unenforced",
        "admission-drift",
        "already-authorized",
        "foreign-secret",
    ],
)
def test_grant_requires_live_metadata_witness(tmp_path, monkeypatch, change, case):
    reg = enroll(tmp_path, change)
    result, grants, calls = recording_transport(change, case)
    monkeypatch.setattr(subprocess, "run", result)
    assert run(
        [
            "grant-first-create",
            "--registration",
            str(reg),
            "--digest",
            "descriptor",
            "--release",
            "unused",
            "--evidence",
            "unused",
            "--enrollment",
            str(tmp_path),
        ]
    ) == int(change != "pass")
    assert len(grants) == int(change == "pass")
    if grants:
        assert any(
            "--raw=/api/v1/namespaces/perf-platform/secrets?dryRun=All" in str(cmd)
            for cmd in calls
        )
        assert calls[-1] == grants[0]
        assert "--role=first-create" in grants[0]
