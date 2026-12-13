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


def independent_reader(target, job, step):
    pod = deepcopy(job["spec"]["template"])
    pod.update(apiVersion="v1", kind="Pod")
    pod["metadata"].update(name=step + "-observer", namespace=NS)
    container = pod["spec"]["containers"][0]
    container.update(command=["sleep"], args=["900"])
    create(target, pod)
    target.run(
        "-n",
        NS,
        "wait",
        "--for=condition=Ready",
        "pod/" + step + "-observer",
        "--timeout=100s",
        timeout=110,
    )


def query(target, sql, login="admin", step="database-roles"):
    switch = {
        "admin": "",
        "migration": "export PGUSER=perfeng_migration PGPASSWORD=$MIGRATION_PASSWORD",
        "keycloak": 'export PGUSER=perfeng_checkout_keycloak PGDATABASE=keycloak PGPASSWORD="$KEYCLOAK_PASSWORD"',
        "runtime": "export PGUSER=perfeng_runtime PGPASSWORD=$RUNTIME_PASSWORD",
    }[login]
    reply = target.run(
        "-n",
        NS,
        "exec",
        "-i",
        step + "-observer",
        "--",
        "sh",
        "-ec",
        'test "$PGSSLMODE" = verify-full && test "$PGREQUIREAUTH" = scram-sha-256 && test "$PGHOST" = postgres.perf-platform.svc.cluster.local && test -s "$PGSSLROOTCERT" || exit 1\n'
        + switch
        + "\nexec psql -XwqAt -v ON_ERROR_STOP=1",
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


def install_writer(target, tmp, preview, step):
    actor = step + "-writer"
    claim_name = step + "-dispatch"
    claim_data = {k: v for k, v in preview.items() if k not in ("job", "admission")}
    sa = create(
        target,
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"namespace": NS, "name": actor},
            "automountServiceAccountToken": False,
        },
    )
    claim = create(
        target,
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": claim_name, "namespace": NS},
            "immutable": False,
            "data": {**claim_data, "writerUid": sa["metadata"]["uid"]},
        },
    )
    install_guard(target, preview["admission"])
    role(
        target,
        NS,
        actor,
        actor,
        [
            {"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["create"]},
            {
                "apiGroups": [""],
                "resources": ["configmaps"],
                "resourceNames": [claim_name],
                "verbs": ["get", "patch"],
            },
        ],
    )
    target.run(
        "create",
        "clusterrolebinding",
        actor,
        "--clusterrole=lab-identity",
        "--serviceaccount=" + NS + ":" + actor,
    )
    role(
        target,
        NS,
        step + "-recovery",
        READER,
        [
            {
                "apiGroups": ["batch"],
                "resources": ["jobs"],
                "resourceNames": [preview["job"]["metadata"]["name"]],
                "verbs": ["get"],
            }
        ],
    )
    return target.actor_config(tmp, actor, duration="10m", namespace=NS), claim[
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
        names[0] + "-review",
        "--verb=get",
        "--resource=validatingadmissionpolicies,validatingadmissionpolicybindings",
        *["--resource-name=" + name for name in names],
    )
    target.run(
        "create",
        "clusterrolebinding",
        names[0] + "-review",
        "--clusterrole=" + names[0] + "-review",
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


def rehearse(lab, tmp, stage, owners):
    stage = list(stage)
    stage[stage.index("--stage") + 1] = "preparation"
    sign_inputs(tmp, stage, owners)
    steps = ["database-roles"]
    if os.environ.get("PERFENG_KEYCLOAK_DATABASE") == "1":
        steps.append("keycloak-database")
    for step in steps:
        result = rehearse_job(lab, tmp, stage, step)
        path = Path(os.environ["PERFENG_STORAGE19_LAB"]) / (step + ".json")
        path.write_text(json.dumps(result))


def verify_absent(target, step):
    if step == "database-roles":
        assert (
            query(
                target,
                "SELECT count(*) FROM pg_roles WHERE rolname IN ('perfeng_runtime','perfeng_migration')",
            )
            == "0"
        )
    else:
        prestate = query(
            target,
            """SELECT (SELECT count(*) FROM pg_database WHERE datname='keycloak'),
            (SELECT count(*) FROM pg_roles WHERE rolname='perfeng_checkout_keycloak')""",
            step=step,
        )
        assert prestate == "0|0"


def rehearse_job(lab, tmp, stage, step):
    target, tools = lab
    work = tmp / step
    work.mkdir(mode=0o700)
    attempt = str(uuid.uuid4())
    cmd = [step, *stage[1:]]
    cmd[cmd.index("--stage") : cmd.index("--stage") + 2] = ["--attempt", attempt]
    preview = HandoffCLI().json(*cmd, cwd=tmp)
    independent_reader(target, preview["job"], step)
    verify_absent(target, step)
    grant = install_writer(target, work, preview, step)
    args = writer_command(tmp, stage, attempt, grant, step)
    env = lose_ack(work)
    sent = subprocess.run(args, cwd=tmp, env=env, capture_output=True, timeout=100)
    assert b"create unacknowledged" in sent.stderr, sent.stderr
    witness = json.loads((work / "job-witness.json").read_bytes())
    assert witness["requestDigest"] == preview["requestDigest"]
    create_audit = audit_create(target, tools, step)
    uid = create_audit["responseObject"]["metadata"]["uid"]
    # Kubernetes audits the decoded, defaulted request. The transport witness above
    # covers the wire bytes; the recovery command compares the full defaulted spec.
    assert create_audit["requestObject"]["metadata"] == preview["job"]["metadata"]
    assert uid == witness["uid"]
    fresh = work / "fresh"
    fresh.mkdir()
    repeat = subprocess.run(args, cwd=fresh, env=env, capture_output=True, timeout=100)
    assert repeat.returncode and b"spent" in repeat.stderr
    target.run(
        "-n",
        NS,
        "wait",
        "--for=condition=complete",
        "job/" + preview["job"]["metadata"]["name"],
        "--timeout=240s",
        timeout=250,
    )
    recovered = HandoffCLI().json(*cmd, "--recover-uid", uid, cwd=fresh)
    assert recovered["observedUid"] == uid
    assert (
        HandoffCLI().run(*cmd, "--recover-uid", str(uuid.uuid4()), cwd=fresh).returncode
    )
    assert audit_create(target, tools, step)["auditID"] == create_audit["auditID"]
    result = (
        verify_logins(target) if step == "database-roles" else verify_keycloak(target)
    )
    return {
        **{k: v for k, v in recovered.items() if k not in ("job", "admission")},
        "auditID": create_audit["auditID"],
        "logins": result,
        "creates": 1,
        "recoveryCreates": 0,
    }


def audit_create(target, tools, step):
    received = [
        e
        for e in events(target, tools)
        if e["user"]["username"]
        == "system:serviceaccount:" + NS + ":" + step + "-writer"
        and e["verb"] == "create"
        and e["objectRef"]["resource"] == "jobs"
    ]
    assert [e["stage"] for e in received] == ["RequestReceived", "ResponseComplete"]
    assert (
        received[0]["auditID"] == received[1]["auditID"]
        and received[1]["responseStatus"]["code"] == 201
    )
    return received[1]


def writer_command(tmp, stage, attempt, grant, step):
    return [
        sys.executable,
        "-m",
        "qualification.e3",
        step,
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
        grant[0],
        "--claim-uid",
        grant[1],
    ]


def verify_keycloak(target):
    """Observe committed ownership and a fresh password-authenticated TLS connection."""
    step = "keycloak-database"
    ownership = query(
        target,
        """
        SELECT current_user, pg_get_userbyid(d.datdba), d.datallowconn, d.datistemplate,
          r.rolcanlogin, r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls,
          EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid)
        FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba WHERE d.datname='keycloak'
    """,
        step=step,
    ).split("|")
    assert ownership == [
        "postgres",
        "perfeng_checkout_keycloak",
        "t",
        "f",
        "t",
        "f",
        "f",
    ]
    login = query(
        target,
        """
        SELECT current_user, session_user, current_database(), ssl, version,
          has_schema_privilege(current_user,'public','USAGE'),
          has_schema_privilege(current_user,'public','CREATE')
        FROM pg_stat_ssl WHERE pid=pg_backend_pid()
    """,
        "keycloak",
        step,
    ).split("|")
    assert login[:4] == [
        "perfeng_checkout_keycloak",
        "perfeng_checkout_keycloak",
        "keycloak",
        "t",
    ]
    assert login[4] in ("TLSv1.2", "TLSv1.3") and login[5:] == ["t", "t"]
    return {
        "databaseOwner": ownership[1],
        "catalogObserver": ownership[0],
        "sessionUser": login[1],
        "database": login[2],
        "tls": login[4],
        "sslmode": "verify-full",
        "requiredAuth": "scram-sha-256",
    }
