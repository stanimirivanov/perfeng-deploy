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
from storage.first_delivery import seal
from activation.stage import enroll_keys, install_claim, scope_uri
from .support import HandoffCLI, wait_policy
from .server_input import PROBE, NS, POLICY, WRITER, enroll_storage
from .postgres_inputs import (
    AUTH,
    STORAGE,
    TLS,
    lab_identities,
    owner_checks,
    owner_create,
    owner_environment,
    read_rows,
    stage_command,
    writes,
)
from .audit import events
from .test_secret_drain_live import can_create, check_server, pending

pytestmark = pytest.mark.integration
CLAIM = "e3-server-dispatch"
E3 = (sys.executable, "-m", "qualification.e3")
SYNTHETIC_STORAGE = {"accessKey": "fixture", "secretKey": "private-storage-canary"}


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


def row_at(cwd, cmd, *, eligible=False):
    reply = HandoffCLI().run(*cmd, cwd=cwd)
    assert reply.returncode == (0 if eligible else 1)
    report = json.loads(reply.stdout)
    assert report["eligible"] is eligible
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
                            "credentials": [SYNTHETIC_STORAGE],
                        }
                    ]
                }
            )
        },
    }
    trust = Path(cmd[cmd.index("--checkout-enrollment") + 1]) / "first-create"
    seal(tmp, trust, package)
    owner = tmp / "owner-custody"
    owner.mkdir()
    shutil.copyfile(trust / "storage.json", owner / "storage.json")
    (trust / "recovery.age").rename(owner / "recovery.age")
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
        "PYTHONPATH": "",
        "PATH": str(directory) + os.pathsep + os.environ["PATH"],
    }


def submit(args, cwd, env):
    result = subprocess.run(
        args,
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


def enroll_lab_uid(enroll, target):
    enrollment = Path(enroll) / "first-create"
    enrollment.mkdir(exist_ok=True)
    (enrollment / "storage-lab.json").write_text(
        json.dumps({"context": target.context, "kubeSystemUid": target.cluster_uid()})
    )


def test_server_first_create_lost_reply_and_stage_recovery(storage_lab, tmp_path):
    target, tools = storage_lab
    server = server_identity(storage_lab)
    cmd, owners, prefix = database_checkpoint(storage_lab, tmp_path)
    owner = owners["Storage and Operations"]
    if os.environ.get("PERFENG_DATABASE_ROLES") == "1":
        from .database_roles import provision_inputs

        report, _ = row_at(tmp_path, cmd)
        provision_inputs(target, tmp_path, report["rows"], SYNTHETIC_STORAGE)
        prefix = events(*storage_lab)
    old, _, _, attempt = enroll_storage(target, tmp_path)
    prefix = after_binding_probe(storage_lab, prefix)
    configure(target)
    bind_storage(tmp_path, target, old, attempt, cmd)
    registration = None
    if os.environ.get("PERFENG_FOUNDATION_SYNC") == "1":
        from .foundation import missing_server

        registration = missing_server(target, tools, tmp_path, cmd[2])
    scope = provision_claim(target, tmp_path, cmd, attempt)
    send_with_lost_reply(tmp_path)
    target.run("-n", NS, "delete", "rolebinding", WRITER)
    assert server_identity(storage_lab) == server
    prove_recovery(storage_lab, tmp_path, cmd, owner, (attempt, scope, prefix))
    verify_combined_checkpoint(storage_lab, tmp_path, cmd)
    if registration is not None:
        from .foundation import rehearse

        rehearse(storage_lab, tmp_path, cmd, owner, registration)
        if os.environ.get("PERFENG_DATABASE_ROLES") == "1":
            from .database_roles import rehearse as rehearse_roles

            rehearse_roles(storage_lab, tmp_path, cmd, owners)


def prove_recovery(storage_lab, tmp_path, cmd, key, attempt_scope):
    attempt, scope, prefix = attempt_scope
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
    owner_review(storage_lab, tmp_path, report, scope, prefix)
    assert r["status"] == "blocked"
    install_claim(tmp_path, r, ec.generate_private_key(ec.SECP256R1()))
    assert row_at(fresh, cmd)[1]["status"] == "blocked"
    install_claim(tmp_path, r, key)
    _, r = row_at(fresh, cmd, eligible=True)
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


def owner_review(storage_lab, tmp, report, scope, prefix):
    target, tools = storage_lab
    obj = target.obj("-n", NS, "get", "secret", scope["secretName"])
    claim = target.obj("-n", NS, "get", "cm", CLAIM)
    (tmp / "claim.json").write_text(json.dumps(claim))
    (tmp / "stage.json").write_text(json.dumps(report))
    complete = events(target, tools)
    assert complete[: len(prefix)] == prefix
    audit = complete[len(prefix) :]

    def inspect(selected, body):
        (tmp / "audit.jsonl").write_text("\n".join(map(json.dumps, selected)))
        result = subprocess.run(
            [
                *E3,
                "observe",
                "--claim",
                tmp / "claim.json",
                "--stage",
                tmp / "stage.json",
                "--package",
                tmp / "foundations/package",
                "--enrollment",
                tmp / "owner-custody",
                "--audit",
                tmp / "audit.jsonl",
            ],
            env={**os.environ, "PYTHONPATH": str(REPO / "src")},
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
    package = tmp / "foundations/package"
    original = package.read_bytes()
    package.write_bytes(original + b" ")
    refused = submit(args, fresh, env)
    assert refused.returncode and b"Storage authorization differs" in refused.stderr
    package.write_bytes(original)
    with subprocess.Popen(
        args,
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


def database_checkpoint(storage_lab, tmp):
    target, tools = storage_lab
    writer, observer = lab_identities(target, tmp)
    enroll, cmd = stage_command(tmp, observer, tools.cosign)
    db_key, storage_key = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
    owners = [
        (role, key)
        for role, key in (("Database", db_key), ("Storage and Operations", storage_key))
    ]
    if os.environ.get("PERFENG_DATABASE_ROLES") == "1":
        owners.append(
            ("Infrastructure and Operations", ec.generate_private_key(ec.SECP256R1()))
        )
    enroll_keys(
        enroll,
        [
            ({"evidenceJWT": {"iss": scope_uri([target.cluster_uid(), role])}}, key)
            for role, key in owners
        ],
    )
    env = owner_environment(tmp, writer)
    initial = read_rows(tmp, cmd)
    assert set(initial) == {TLS, AUTH, STORAGE}
    assert all("required object absent" in r["remediation"] for r in initial.values())
    for i, (name, files, receipt) in enumerate(
        (
            (TLS, {"tls.crt": "DB_CERT", "tls.key": "DB_KEY"}, "TLS_RECEIPT"),
            (AUTH, {"password": "DB_PASSWORD_FILE"}, "AUTH_RECEIPT"),
        )
    ):
        assert owner_create(env, i).returncode == 0
        row = read_rows(tmp, cmd)[name]
        owner_checks(writer, row, env, env[receipt], files)
        install_claim(tmp, row, db_key)
    target.run("-n", NS, "delete", "rolebinding", "lab-first-create")
    assert not can_create(writer)
    rows = read_rows(tmp, cmd)
    assert rows[TLS]["status"] == rows[AUTH]["status"] == "verified"
    assert (
        rows[STORAGE]["status"] == "blocked"
        and "required object absent" in rows[STORAGE]["remediation"]
    )
    prefix = events(target, tools)
    domain = [
        e
        for e in prefix
        if e["objectRef"].get("namespace") == NS
        and e["objectRef"]["resource"] == "secrets"
    ]
    assert not pending(domain)
    end = [
        (
            e["verb"],
            e["objectRef"]["name"],
            e["user"]["username"],
            e["responseStatus"]["code"],
        )
        for e in domain
        if e["stage"] == "ResponseComplete"
    ]
    assert end == [
        ("create", n, f"system:serviceaccount:{NS}:db-writer", 201) for n in (TLS, AUTH)
    ]
    return cmd, dict(owners), prefix


def verify_combined_checkpoint(storage_lab, tmp, cmd):
    target, tools = storage_lab
    report, _ = row_at(tmp / "fresh", cmd, eligible=True)
    due = {
        r["requirement"]["name"]: r for r in report["rows"] if r["status"] != "future"
    }
    assert set(due) == {TLS, AUTH, STORAGE}
    assert all(r["status"] == "verified" for r in due.values())
    receipt = tmp / "evidence" / (due[TLS]["requirementDigest"].split(":")[1] + ".jwt")
    token = receipt.read_bytes()
    receipt.unlink()
    blocked, _ = row_at(tmp / "fresh", cmd)
    assert [
        r["requirement"]["name"] for r in blocked["rows"] if r["status"] == "blocked"
    ] == [TLS]
    receipt.write_bytes(token)
    resumed, _ = row_at(tmp / "fresh", cmd, eligible=True)
    assert resumed == report
    names = [TLS, AUTH]
    if os.environ.get("PERFENG_DATABASE_ROLES") == "1":
        names.extend(
            [
                "perfeng-checkout-439-keycloak-db",
                "perfeng-control-plane-database",
                "perfeng-control-plane-registry",
                "perfeng-s3-auth",
            ]
        )
    observed = writes(target, tools)
    assert observed == [("create", name, 201) for name in [*names, STORAGE]]
    checkpoint = {name: row["evidenceScope"]["object"] for name, row in due.items()}
    path = Path(os.environ["PERFENG_STORAGE19_LAB"]) / "foundation-checkpoint.json"
    path.write_text(
        json.dumps(
            {
                "descriptor": report["descriptor"],
                "targetUid": report["targetUid"],
                "objects": checkpoint,
                "foundationSecretCreates": sum(name in due for _, name, _ in observed),
                "eligible": report["eligible"],
            }
        )
    )


def send_with_lost_reply(tmp_path):
    for name in ("package", "package.jwt"):
        (tmp_path / name).rename(tmp_path / "foundations" / name)
    args = [
        os.environ.get("PERFENG_INSTALLER", "perfeng-install"),
        "deliver-seaweedfs",
        tmp_path,
    ]
    env = intercept(tmp_path)
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    prove_single_send(args, tmp_path, fresh, env)


def after_binding_probe(storage_lab, prefix):
    probe_events = events(*storage_lab)
    assert probe_events[: len(prefix)] == prefix
    assert all(
        e.get("requestURI") == PROBE
        for e in probe_events[len(prefix) :]
        if e.get("objectRef", {}).get("resource") == "secrets"
        and e["objectRef"].get("namespace") == NS
    )
    return probe_events


def bind_storage(tmp_path, target, old, attempt, cmd):
    enroll_lab_uid(tmp_path / "enrollment", target)
    (tmp_path / "foundations").mkdir()
    (tmp_path / "foundations/storage.kubeconfig").write_bytes(
        old.kubeconfig.read_bytes()
    )
    (tmp_path / "enrollment/foundations.json").write_text(
        json.dumps(
            dict(
                descriptor=cmd[2],
                targetUid=target.cluster_uid(),
                storageUid=attempt["actorUID"],
                attempt=attempt["attempt"],
                packageVersion=attempt["packageVersion"],
            )
        )
    )
