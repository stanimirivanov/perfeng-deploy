"""Database-owner setup and independent observations for the disposable #21 route."""

from base64 import b64encode
from copy import deepcopy
from pathlib import Path
import json
import os
import secrets
import shutil
import subprocess
import sys
import uuid


from checkout_fixtures import REPO
from handoff.canonical_json import encode
from test_stage_verifier import install_claim
from .support import HandoffCLI
from .test_root_sync_live import events

NS = "perf-platform"
NAME = "perfeng-checkout-439-database-roles"
CLAIM = "database-roles-dispatch"
ACTOR = "database-roles-writer"
READER = "stage-observer"


def create(target, obj):
    return json.loads(
        target.run("create", "-f", "-", "-o", "json", data=encode(obj)).stdout
    )


def role(target, namespace, name, actor, rules):
    base = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "metadata": {"name": name, "namespace": namespace},
    }
    create(target, {**base, "kind": "Role", "rules": rules})
    create(
        target,
        {
            **base,
            "kind": "RoleBinding",
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": name,
            },
            "subjects": [{"kind": "ServiceAccount", "namespace": NS, "name": actor}],
        },
    )


def provision_inputs(target, tmp, rows, storage):
    """Provision all due synthetic inputs and enroll independent lab owners for this stage."""
    target.run("create", "namespace", "perf-generators")
    identities = {}
    for row in rows:
        req = row["requirement"]
        if req["stage"] != "preparation":
            continue
        name, ns, kind = req["name"], req["namespace"], req["kind"]
        values = {key: secrets.token_urlsafe(32) for key in req["keys"]}
        if name == "perfeng-checkout-439-postgres-ca":
            values = {"ca.pem": (tmp / "ca.crt").read_text()}
        elif name == "perfeng-s3-auth":
            values = {
                "access-key": storage["accessKey"],
                "secret-key": storage["secretKey"],
            }
        elif "registry" in name:
            values = {".dockerconfigjson": json.dumps({"auths": {}})}
        obj = {
            "apiVersion": "v1",
            "kind": kind,
            "metadata": {"name": name, "namespace": ns},
            "immutable": True,
        }
        if kind == "ConfigMap":
            obj["data"] = values
        else:
            obj["stringData"] = values
            if ".dockerconfigjson" in values:
                obj["type"] = "kubernetes.io/dockerconfigjson"
        create(target, obj)
        observed = target.obj("-n", ns, "get", kind, name)
        expected = (
            values
            if kind == "ConfigMap"
            else {k: b64encode(v.encode()).decode() for k, v in values.items()}
        )
        if observed["data"] != expected or observed.get("immutable") is not True:
            raise AssertionError("Owner readback differs for " + name)
        identities[name] = {
            field: observed["metadata"][field] for field in ("uid", "resourceVersion")
        }
        role(
            target,
            ns,
            "observe-" + name,
            READER,
            [
                {
                    "apiGroups": [""],
                    "resources": [kind.lower() + "s"],
                    "resourceNames": [name],
                    "verbs": ["get"],
                }
            ],
        )

    (tmp / "preparation-identities.json").write_text(json.dumps(identities))


def sign_inputs(tmp, cmd, keys):
    reply = HandoffCLI().run(*cmd, cwd=tmp)
    assert reply.returncode == 1
    due = [r for r in json.loads(reply.stdout)["rows"] if r["status"] != "future"]
    assert all("evidenceJWT" in r for r in due)
    checkpoint = (
        Path(os.environ["PERFENG_STORAGE19_LAB"]) / "foundation-checkpoint.json"
    )
    identities = {
        **json.loads(checkpoint.read_bytes())["objects"],
        **json.loads((tmp / "preparation-identities.json").read_bytes()),
    }
    assert {r["requirement"]["name"] for r in due} == identities.keys()
    for r in due:
        assert identities[r["requirement"]["name"]] == r["evidenceScope"]["object"]
        install_claim(tmp, r, keys[r["requirement"]["role"]])
    assert HandoffCLI().json(*cmd, cwd=tmp)["eligible"]


def independent_reader(target, job):
    pod = deepcopy(job["spec"]["template"])
    pod.update(apiVersion="v1", kind="Pod")
    pod["metadata"].update(name="database-roles-observer", namespace=NS)
    container = pod["spec"]["containers"][0]
    container.update(command=["sleep"], args=["900"])
    create(target, pod)
    target.run(
        "-n",
        NS,
        "wait",
        "--for=condition=Ready",
        "pod/database-roles-observer",
        "--timeout=100s",
        timeout=110,
    )


def query(target, sql, login="admin"):
    switch = {
        "admin": "",
        "migration": "export PGUSER=perfeng_migration PGPASSWORD=$MIGRATION_PASSWORD",
        "runtime": "export PGUSER=perfeng_runtime PGPASSWORD=$RUNTIME_PASSWORD",
    }[login]
    reply = target.run(
        "-n",
        NS,
        "exec",
        "-i",
        "database-roles-observer",
        "--",
        "sh",
        "-ec",
        switch + "\nexec psql -XwqAt -v ON_ERROR_STOP=1",
        data=(sql + "\n").encode(),
    )
    return reply.stdout.decode().strip()


def verify_logins(target):
    sql = """SELECT current_user, current_database(), ssl, version,
      has_database_privilege(current_user,current_database(),'CONNECT'),
      has_database_privilege(current_user,current_database(),'CREATE'),
      rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls,
      EXISTS(SELECT FROM pg_auth_members WHERE roleid=r.oid OR member=r.oid)
      FROM pg_stat_ssl, pg_roles r WHERE pid=pg_backend_pid() AND rolname=current_user;"""
    results = {}
    for login, create_privilege in [("migration", "t"), ("runtime", "f")]:
        result = query(target, sql, login).split("|")
        assert result[:3] == ["perfeng_" + login, "perfeng", "t"]
        assert result[3] in ("TLSv1.2", "TLSv1.3")
        assert result[4:] == ["t", create_privilege, "f", "f"]
        results[login] = result
    return results


def install_writer(target, tmp, preview):
    claim_data = {k: v for k, v in preview.items() if k not in ("job", "admission")}
    sa = create(
        target,
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"namespace": NS, "name": ACTOR},
            "automountServiceAccountToken": False,
        },
    )
    claim = create(
        target,
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": CLAIM, "namespace": NS},
            "immutable": False,
            "data": {**claim_data, "writerUid": sa["metadata"]["uid"]},
        },
    )
    install_guard(target, preview["admission"])
    role(
        target,
        NS,
        ACTOR,
        ACTOR,
        [
            {"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["create"]},
            {
                "apiGroups": [""],
                "resources": ["configmaps"],
                "resourceNames": [CLAIM],
                "verbs": ["get", "patch"],
            },
        ],
    )
    target.run(
        "create",
        "clusterrolebinding",
        ACTOR,
        "--clusterrole=lab-identity",
        "--serviceaccount=" + NS + ":" + ACTOR,
    )
    role(
        target,
        NS,
        "database-roles-recovery",
        READER,
        [
            {
                "apiGroups": ["batch"],
                "resources": ["jobs"],
                "resourceNames": [NAME],
                "verbs": ["get"],
            }
        ],
    )
    return target.actor_config(tmp, ACTOR, duration="10m", namespace=NS), claim[
        "metadata"
    ]["uid"]


def install_guard(target, policies):
    from .support import wait_policy

    for policy in policies:
        create(target, policy)
    names = [
        p["metadata"]["name"]
        for p in policies
        if p["kind"] == "ValidatingAdmissionPolicy"
    ]
    wait_policy(target, *names)
    target.run(
        "create",
        "clusterrole",
        "roles-review-admission",
        "--verb=get",
        "--resource=validatingadmissionpolicies,validatingadmissionpolicybindings",
        *["--resource-name=" + name for name in names],
    )
    target.run(
        "create",
        "clusterrolebinding",
        "roles-review-admission",
        "--clusterrole=roles-review-admission",
        "--serviceaccount=" + NS + ":" + READER,
    )


def lose_ack(tmp):
    """Forward exact stdin to the real API, witness its 201 response, then discard the reply."""
    directory = tmp / "lost-job-reply"
    directory.mkdir()
    proxy = directory / "curl"
    proxy.write_text(
        """#!/usr/bin/env python3
import hashlib,json,os,pathlib,subprocess,sys
args=sys.argv[1:]
if not args[-1].endswith('/apis/batch/v1/namespaces/perf-platform/jobs'):
    os.execv(NATIVE,[NATIVE,*args])
payload=sys.stdin.buffer.read()
args[args.index('--output')+1]='-'
reply=subprocess.run([NATIVE,*args],input=payload,capture_output=True)
if reply.returncode or not reply.stdout.endswith(b'201'): sys.exit(2)
obj=json.loads(reply.stdout[:-3])
with open(WITNESS,'x') as witness:
    json.dump({'uid':obj['metadata']['uid'],'requestDigest':'sha256:'+hashlib.sha256(payload).hexdigest()},witness)
sys.exit(1)
""".replace("NATIVE", repr(shutil.which("curl"))).replace(
            "WITNESS", repr(str(tmp / "job-witness.json"))
        )
    )
    proxy.chmod(0o700)
    return {
        **os.environ,
        "PATH": str(directory) + os.pathsep + os.environ["PATH"],
        "PYTHONPATH": str(REPO / "src"),
    }


def rehearse(target, tools, tmp, stage, owners):
    stage = list(stage)
    stage[stage.index("--stage") + 1] = "preparation"
    sign_inputs(tmp, stage, owners)
    attempt = str(uuid.uuid4())
    cmd = ["database-roles", *stage[1:]]
    cmd[cmd.index("--stage") : cmd.index("--stage") + 2] = ["--attempt", attempt]
    preview = HandoffCLI().json(*cmd, cwd=tmp)
    independent_reader(target, preview["job"])
    assert (
        query(
            target,
            "SELECT count(*) FROM pg_roles WHERE rolname IN ('perfeng_runtime','perfeng_migration');",
        )
        == "0"
    )
    writer, claim = install_writer(target, tmp, preview)
    args = writer_command(tmp, stage, attempt, writer, claim)
    env = lose_ack(tmp)
    sent = subprocess.run(args, cwd=tmp, env=env, capture_output=True, timeout=100)
    assert b"create unacknowledged" in sent.stderr, sent.stderr
    witness = json.loads((tmp / "job-witness.json").read_bytes())
    assert witness["requestDigest"] == preview["requestDigest"]
    create_audit = audit_create(target, tools)
    uid = create_audit["responseObject"]["metadata"]["uid"]
    # Kubernetes audits the decoded, defaulted request. The transport witness above
    # covers the wire bytes; the recovery command compares the full defaulted spec.
    assert create_audit["requestObject"]["metadata"] == preview["job"]["metadata"]
    assert uid == witness["uid"]
    fresh = tmp / "database-recovery"
    fresh.mkdir()
    repeat = subprocess.run(args, cwd=fresh, env=env, capture_output=True, timeout=100)
    assert repeat.returncode and b"spent" in repeat.stderr
    target.run(
        "-n",
        NS,
        "wait",
        "--for=condition=complete",
        "job/" + NAME,
        "--timeout=240s",
        timeout=250,
    )
    recovered = HandoffCLI().json(*cmd, "--recover-uid", uid, cwd=fresh)
    assert recovered["observedUid"] == uid
    assert (
        HandoffCLI().run(*cmd, "--recover-uid", str(uuid.uuid4()), cwd=fresh).returncode
    )
    assert audit_create(target, tools)["auditID"] == create_audit["auditID"]
    result = verify_logins(target)
    return {
        **{k: v for k, v in recovered.items() if k not in ("job", "admission")},
        "auditID": create_audit["auditID"],
        "logins": result,
        "creates": 1,
        "recoveryCreates": 0,
    }


def audit_create(target, tools):
    received = [
        e
        for e in events(target, tools)
        if e["user"]["username"] == "system:serviceaccount:" + NS + ":" + ACTOR
        and e["verb"] == "create"
        and e["objectRef"]["resource"] == "jobs"
    ]
    assert [e["stage"] for e in received] == ["RequestReceived", "ResponseComplete"]
    assert (
        received[0]["auditID"] == received[1]["auditID"]
        and received[1]["responseStatus"]["code"] == 201
    )
    return received[1]


def writer_command(tmp, stage, attempt, writer, claim):
    return [
        sys.executable,
        "-m",
        "qualification.e3",
        "database-roles",
        "--release",
        stage[1],
        "--digest",
        stage[2],
        "--registration",
        tmp / "registration.json",
        "--enrollment",
        tmp / "enrollment",
        "--attempt",
        attempt,
        "--evidence",
        tmp / "evidence",
        "--writer",
        writer,
        "--claim-uid",
        claim,
    ]
