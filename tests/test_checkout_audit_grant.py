"""Conformance at the public disposable grant command and its tool boundaries."""

import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from qualification.e3 import run

UID = "9790cb2c-ce68-4673-b19e-a12a0d431c45"
CTX = "kind-perfeng-access70-disposable"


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
        "admission-drift",
    ],
)
def test_grant_requires_live_metadata_witness(tmp_path, monkeypatch, change):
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
    uri = None
    grants = []
    calls = []

    def result(cmd, **kwargs):
        nonlocal uri
        calls.append(cmd)
        code, data = 0, {}
        if "view" in cmd:
            data = {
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
        elif "namespace" in cmd:
            data = {"metadata": {"uid": UID if change != "wrong-live-uid" else "other"}}
        elif "pod" in cmd:
            args = [
                "--audit-policy-file=/etc/kubernetes/qualification-audit-policy.json",
                "--audit-log-path=/var/log/qualification-audit/audit.log",
            ]
            if change != "audit-off":
                args.append("--audit-log-mode=blocking-strict")
            data = {
                "items": [
                    {
                        "spec": {
                            "nodeName": CTX[5:] + "-control-plane",
                            "containers": [{"command": args}],
                        }
                    }
                ]
            }
        elif "info" in cmd:
            data = b"wrong" if change == "wrong-daemon" else b"daemon"
        elif "cat" in cmd:
            data = b"other" if change == "wrong-policy" else b"policy"
        elif "role" in cmd:
            data = {
                "rules": [
                    {"apiGroups": [""], "resources": ["secrets"], "verbs": ["create"]}
                ]
            }
        elif "serviceaccount" in cmd:
            data = {"metadata": {"uid": "writer-uid"}}
        elif "configmap" in cmd:
            data = {
                "immutable": True,
                "data": {
                    "actorUID": "writer-uid",
                    "actor": "system:serviceaccount:perf-platform:perfeng-e3-secret-writer",
                },
            }
        elif "diff" in cmd:
            assert Path(cmd[-1]).is_file()
            code = int(change == "admission-drift")
        elif any(str(arg).startswith("--raw=") for arg in cmd):
            uri = next(arg[6:] for arg in cmd if arg.startswith("--raw="))
            assert "dryRun=All" in uri and "data" not in json.loads(kwargs["input"])
        elif "tail" in cmd:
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
            if change == "stale":
                rows[1]["requestURI"] = "/old"
            if change == "partial":
                rows.pop()
            if change == "body":
                rows[0]["requestObject"] = {}
            if change == "wrong-id":
                rows[1]["auditID"] = "two"
            data = b"\n".join(json.dumps(row).encode() for row in rows)
        elif "rolebinding" in cmd:
            grants.append(cmd)
        else:
            pytest.fail(str(cmd))
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        return subprocess.CompletedProcess(cmd, code, raw, b"")

    monkeypatch.setattr(subprocess, "run", result)
    assert run(
        [
            "grant-first-create",
            "--registration",
            str(reg),
            "--enrollment",
            str(tmp_path),
        ]
    ) == int(change != "pass")
    assert len(grants) == int(change == "pass")
    if grants:
        assert calls[-1] == grants[0]
        assert "--role=first-create" in grants[0]
