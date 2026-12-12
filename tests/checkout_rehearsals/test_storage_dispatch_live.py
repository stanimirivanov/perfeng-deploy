"""Drive the disposable adapter, drop a real API reply, then use installed #20."""

import json
import os
from pathlib import Path
import subprocess
import sys
import shutil
import time

from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from checkout_fixtures import REPO
from test_stage_verifier import enroll_keys, install_claim, scope_uri
from .support import HandoffCLI, wait_policy
from .test_e3_first_create_live import NS, POLICY, WRITER, setup
from .test_postgres_foundations_live import stage_command
from .test_root_sync_live import events
from .test_secret_drain_live import check_server, pending

pytestmark = pytest.mark.integration
CLAIM = "e3-server-dispatch"
ADAPTER = REPO / "qualification/e3/server_first_create.py"


def configure(target):
    for ns, kind, role, actor, args in (
        (
            [],
            "clusterrole",
            "storage-identify",
            "e3-observer",
            ["--verb=get", "--resource=namespaces", "--resource-name=kube-system"],
        ),
        (
            [],
            "clusterrole",
            "storage-identify-writer",
            WRITER,
            ["--verb=get", "--resource=namespaces", "--resource-name=kube-system"],
        ),
        (
            ["-n", NS],
            "role",
            "dispatch",
            WRITER,
            ["--verb=get,patch", "--resource=configmaps", "--resource-name=" + CLAIM],
        ),
        (
            ["-n", NS],
            "role",
            "parameter",
            WRITER,
            ["--verb=get", "--resource=configmaps", "--resource-name=" + POLICY],
        ),
    ):
        target.run(*ns, "create", kind, role, *args)
        target.run(
            *ns,
            "create",
            kind + "binding",
            role,
            f"--{kind}={role}",
            f"--serviceaccount={NS}:{actor}",
        )
    target.run("create", "-f", REPO / "qualification/e3/server-dispatch-policy.yaml")
    wait_policy(target, CLAIM)


def row_at(cwd, cmd):
    reply = HandoffCLI().run(*cmd, cwd=cwd)
    assert reply.returncode == 1
    report = json.loads(reply.stdout)
    assert not report["eligible"]
    (row,) = [
        r
        for r in report["rows"]
        if r["requirement"]["role"] == "Storage and Operations"
        and r["requirement"]["stage"] == "foundations"
    ]
    return report, row


def provision_claim(target, tmp, cmd, attempt):
    report, r = row_at(tmp, cmd)
    assert r.get("remediation", "").startswith("required object absent")
    req = r["requirement"]
    scope = dict(
        descriptor=report["descriptor"],
        targetUid=target.cluster_uid(),
        requirementDigest=r["requirementDigest"],
        namespace=req["namespace"],
        secretName=req["name"],
        secretKey=req["keys"][0],
    )
    target.run(
        "create",
        "-f",
        "-",
        data=json.dumps(
            dict(
                apiVersion="v1",
                kind="ConfigMap",
                immutable=False,
                metadata=dict(name=CLAIM, namespace=NS),
                data={**attempt, **scope},
            )
        ).encode(),
    )
    package = {
        "scope": scope,
        "packageVersion": attempt["packageVersion"],
        "files": {
            scope["secretKey"]: json.dumps(
                {
                    "identities": [
                        {
                            "name": "synthetic",
                            "credentials": [
                                {
                                    "accessKey": "fixture",
                                    "secretKey": "private-storage-canary",
                                }
                            ],
                        }
                    ]
                }
            )
        },
    }
    (tmp / "package.json").write_text(json.dumps(package))
    (tmp / "owner-package.json").write_text(json.dumps(package))
    return scope


def intercept(tmp):
    directory = tmp / "intercept"
    directory.mkdir()
    p = directory / "curl"
    p.write_text(
        """#!/usr/bin/env python3
import json, os, sys, subprocess
native = NATIVE_BINARY
args=sys.argv[1:]
if "--write-out" not in args or not args[-1].endswith("/secrets"):
    os.execv(native, [native,*args])
import pathlib,time
witness=pathlib.Path(WITNESS_PATH)
gate=witness.parent
(gate/"paused").touch()
deadline=time.monotonic()+80
while not (gate/"release").exists():
    if time.monotonic()>deadline: sys.exit(2)
    time.sleep(0.05)
args[args.index("--output")+1]="-"
i=args.index("--write-out")
del args[i:i+2]
p=subprocess.run([native,*args],capture_output=True,stdin=sys.stdin.buffer)
if p.returncode: sys.exit(p.returncode)
meta=json.loads(p.stdout)["metadata"]
with open(witness,"x") as f: json.dump([meta["uid"],meta["resourceVersion"]],f)
sys.exit(1)
""".replace("NATIVE_BINARY", repr(shutil.which("curl"))).replace(
            "WITNESS_PATH", repr(str(tmp / "witness"))
        )
    )
    p.chmod(0o700)
    return {
        **os.environ,
        "PATH": str(directory) + os.pathsep + os.environ["PATH"],
    }


def submit(args, cwd, env):
    result = subprocess.run(
        [sys.executable, ADAPTER, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        timeout=120,
    )
    assert b"private-storage-canary" not in result.stdout + result.stderr
    return result


def writer_stream(target, tools, uid):
    return [
        e
        for e in events(target, tools)
        if e["user"].get("uid") == uid
        and e["verb"] == "create"
        and e["objectRef"]["resource"] == "secrets"
    ]


def test_server_first_create_lost_reply_and_stage_recovery(storage_lab, tmp_path):
    target, tools = storage_lab
    server = server_identity(storage_lab)
    old, _, observer, attempt = setup(target, tmp_path)
    configure(target)
    enroll, cmd = stage_command(tmp_path, observer, tools.cosign)
    owner = ec.generate_private_key(ec.SECP256R1())
    issuer = scope_uri([target.cluster_uid(), "Storage and Operations"])
    enroll_keys(enroll, [({"evidenceJWT": {"iss": issuer}}, owner)])
    scope = provision_claim(target, tmp_path, cmd, attempt)
    args = [
        "--release",
        cmd[1],
        "--digest",
        cmd[2],
        *cmd[3:5],
        "--enrollment",
        enroll,
        "--evidence",
        tmp_path / "evidence",
        "--writer",
        old.kubeconfig,
        "--package",
        tmp_path / "package.json",
    ]
    env = intercept(tmp_path)
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    prove_single_send(args, tmp_path, fresh, env)
    target.run("-n", NS, "delete", "rolebinding", WRITER)
    assert server_identity(storage_lab) == server
    prove_recovery(storage_lab, tmp_path, cmd, owner, (attempt, scope))


def prove_recovery(storage_lab, tmp_path, cmd, key, attempt_scope):
    attempt, scope = attempt_scope
    target, tools = storage_lab
    fresh = tmp_path / "fresh"
    audit = writer_stream(target, tools, attempt["actorUID"])
    assert not pending(audit)
    (accepted,) = [e for e in audit if e["stage"] == "ResponseComplete"]
    assert (
        accepted["responseStatus"]["code"] == 201
        and accepted["annotations"][POLICY + "/attempt"] == attempt["attempt"]
    )
    report, r = row_at(fresh, cmd)
    owner_review(storage_lab, tmp_path, report, scope)
    assert r["status"] == "blocked"
    install_claim(tmp_path, r, ec.generate_private_key(ec.SECP256R1()))
    assert row_at(fresh, cmd)[1]["status"] == "blocked"
    install_claim(tmp_path, r, key)
    _, r = row_at(fresh, cmd)
    assert r["status"] == "verified"
    assert writer_stream(target, tools, attempt["actorUID"]) == audit
    meta = r["evidenceScope"]["object"]
    assert [meta["uid"], meta["resourceVersion"]] == json.loads(
        (tmp_path / "witness").read_bytes()
    )
    (Path(os.environ["PERFENG_STORAGE19_LAB"]) / "proof.json").write_text(
        json.dumps(
            dict(
                scope=scope,
                object=meta,
                attempt=attempt["attempt"],
                createAuditID=accepted["auditID"],
                recoveryCreates=0,
            )
        )
    )


def owner_review(storage_lab, tmp, report, scope):
    target, tools = storage_lab
    obj = target.obj("-n", NS, "get", "secret", scope["secretName"])
    claim = target.obj("-n", NS, "get", "cm", CLAIM)
    (tmp / "claim.json").write_text(json.dumps(claim))
    (tmp / "stage.json").write_text(json.dumps(report))
    audit = events(target, tools)

    def inspect(selected, body):
        (tmp / "audit.jsonl").write_text("\n".join(map(json.dumps, selected)))
        result = subprocess.run(
            [
                "jq",
                "-ce",
                "--slurpfile",
                "claim",
                tmp / "claim.json",
                "--slurpfile",
                "stage",
                tmp / "stage.json",
                "--slurpfile",
                "package",
                tmp / "owner-package.json",
                "--slurpfile",
                "audit",
                tmp / "audit.jsonl",
                "-f",
                ADAPTER.with_name("first-create-observation.jq"),
            ],
            input=json.dumps(body).encode(),
            capture_output=True,
            timeout=10,
        )
        assert b"private-storage-canary" not in result.stdout + result.stderr
        return result

    partial = [
        e
        for e in audit
        if not (
            e["stage"] == "ResponseComplete"
            and e["verb"] == "create"
            and e["objectRef"]["resource"] == "secrets"
            and e["responseStatus"]["code"] == 201
        )
    ]
    assert inspect(partial, obj).returncode
    without_seal = [
        event
        for event in audit
        if not (event["verb"] == "patch" and event["objectRef"].get("name") == CLAIM)
    ]
    assert inspect(without_seal, obj).returncode
    assert inspect(
        audit, {**obj, "metadata": {**obj["metadata"], "uid": "foreign"}}
    ).returncode
    assert inspect(audit, {**obj, "data": {}}).returncode
    accepted = inspect(audit, obj)
    assert accepted.returncode == 0
    assert json.loads(accepted.stdout)["object"]["uid"] == obj["metadata"]["uid"]


def prove_single_send(args, tmp, fresh, env):
    """Stop the owner after acknowledged CAS but before its one Secret POST."""
    package = tmp / "package.json"
    private = json.loads(package.read_bytes())
    package.write_text(
        json.dumps({**private, "scope": {**private["scope"], "targetUid": "foreign"}})
    )
    refused = submit(args, fresh, env)
    assert refused.returncode and b"private package differs" in refused.stderr
    package.write_text(json.dumps(private))
    with subprocess.Popen(
        [sys.executable, ADAPTER, *args],
        cwd=tmp,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as writer:
        try:
            deadline = time.monotonic() + 40
            while not (tmp / "paused").exists():
                assert writer.poll() is None and time.monotonic() < deadline, (
                    "writer stopped before POST"
                )
                time.sleep(0.05)
            refused = submit(args, fresh, env)
            assert refused.returncode and b"spent" in refused.stderr
        finally:
            (tmp / "release").touch()
        stdout, stderr = writer.communicate(timeout=30)
        assert writer.returncode and b"create unacknowledged" in stderr
        assert b"private-storage-canary" not in stdout + stderr
    refused = submit(args, fresh, env)
    assert refused.returncode and b"read-only recovery" in refused.stderr


def server_identity(lab):
    return check_server(
        *lab,
        profile=Path(__file__).parent / "kind" / "storage-dispatch-audit.yaml",
        directory=Path(os.environ["PERFENG_STORAGE19_LAB"]),
    )
