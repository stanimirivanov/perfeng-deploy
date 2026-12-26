"""Simulate independent owner, API audit and SQL observations at process boundaries."""

from hashlib import sha256
from typing import NamedTuple
import json
from pathlib import Path
import subprocess
import time
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from activation.session import save, session_for
from activation.stage import (
    Destination,
    recording_processes,
    install_claim,
    enroll_keys,
    scope_uri,
)
from inputs.observer import UID
from installer.reader import IMAGE, NAME, NS
from .claims import Claim
from .release import selection, STEPS
from .controllers import predecessor
from migration_wire import stored_job, job_create_event


class Writer(NamedTuple):
    token: str
    uid: str


# Synthetic Infrastructure enrollment, independent of the submitted object.
WRITERS = {
    "database-roles": Writer("fixture-role-7daf", "principal-87c1"),
    "keycloak-database": Writer("fixture-keycloak-81dc", "principal-48af"),
}
JOBS = "https://127.0.0.1:6443/apis/batch/v1/namespaces/perf-platform/jobs"


def bearer(cmd):
    headers = [cmd[i + 1] for i, arg in enumerate(cmd[:-1]) if arg == "--header"]
    if (
        len(headers) != 2
        or headers[1] != "Content-Type: application/json"
        or not headers[0].startswith("@")
    ):
        return None
    try:
        return Path(headers[0][1:]).read_bytes()
    except OSError:
        return None


def credential(cmd):
    value = bearer(cmd)
    for step, writer in WRITERS.items():
        if value == f"Authorization: Bearer {writer.token}\n".encode():
            return step
    return None


DB = dict(
    database="perfeng",
    databaseOid=16413,
    schema="perfeng_control",
    serverAddress="10.0.0.6",
    systemIdentifier="7590053841817606305",
    tlsCaDigest="sha256:" + sha256(b"test-ca").hexdigest(),
    tlsHost="postgres.perf-platform.svc.cluster.local",
    tlsMode="verify-full",
    tlsPort=5432,
)


def sign_ledger(enrollment, descriptor, key, rows, *, foreign=False):
    now = int(time.time())
    scope = dict(
        targetUid=UID,
        descriptor=descriptor,
        image=IMAGE,
        sourceRevision="b" * 40 if foreign else "a" * 40,
        destination=DB,
        attempt="initial",
        writerUid="writer-uid",
        ledgerDigest="sha256:"
        + sha256(
            (json.dumps(rows, sort_keys=True, indent=2) + "\n").encode()
        ).hexdigest(),
    )
    token = jwt.encode(
        dict(
            sub=scope_uri(scope),
            iss=scope_uri([UID, "Database"]),
            aud="https://github.com/stanimirivanov/perfeng-deploy#verify-stage",
            iat=now - 1,
            exp=now + 600,
        ),
        key,
        algorithm="ES256",
        headers={"typ": "perfeng-stage-evidence+jwt"},
    )
    save(
        enrollment / "migration-ledger.json",
        dict(attempt="initial", writerUid="writer-uid", rows=rows, jwt=token),
    )


class Wire:
    response = "lost"

    def __init__(self, checkout, patch):
        self.session = session_for(checkout, UID)
        self.digest = checkout[1]
        self.enrollment = self.session / "enrollment"
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.issuer = scope_uri([UID, "Infrastructure"])
        self.api = Destination()
        self.api.cluster_uid = UID
        recording_processes(patch, self.api)
        self.original = subprocess.run
        patch.setattr(subprocess, "run", self.run)
        self.start_recording()
        self.enroll()

    def start_recording(self):
        self.denied = 0
        self.verifications = []
        self.audit = {}
        self.jobs = {}
        self.claims = {}
        self.approvals = {}
        self.seal_attempts = []
        self.approved = {}
        self.guards = {}
        self.posts = []
        self.patches = []
        self.bad = ""

    def enroll(self):
        self.grant = dict(
            targetUid=UID,
            descriptor=self.digest,
            destination=DB,
            forwardPort=15432,
        )
        (self.session / "preparation").mkdir()
        (self.session / "database").mkdir()
        (self.session / "database/ca.crt").write_bytes(b"test-ca")
        for step in STEPS:
            self.grant[step] = dict(
                writerUid=WRITERS[step].uid, claimUid=str(uuid4()), attempt=str(uuid4())
            )
            cfg = json.loads(
                (self.session / "activation/creator.kubeconfig").read_bytes()
            )
            cfg["users"][0]["user"]["token"] = WRITERS[step].token
            save(self.session / "preparation" / f"{step}.kubeconfig", cfg)
        self.apps, self.states = predecessor(self.session, self.grant)
        save(self.enrollment / "preparation.json", self.grant)
        save(
            self.enrollment / "migration-destination.json",
            dict(
                targetUid=UID,
                destination=DB,
                schemaVersion=2,
                jobControllerUid="controller",
            ),
        )
        save(
            self.enrollment / "first-create" / (UID + ".worker.json"),
            dict(name="worker", uid="worker-1"),
        )
        for row in selection().deliveries["inputs"]:
            name = row["name"]
            self.api.objects[name] = (row["kind"].lower() + "s", name + "-uid")
            self.api.versions[name] = "9"

    def sign(self, path, scope):
        now = int(time.time())
        path.write_text(
            jwt.encode(
                dict(
                    sub=scope_uri(scope),
                    iss=self.issuer,
                    aud="https://github.com/stanimirivanov/perfeng-deploy#verify-stage",
                    iat=now - 1,
                    exp=now + 600,
                ),
                self.key,
                algorithm="ES256",
                headers={"typ": "perfeng-stage-evidence+jwt"},
            )
        )

    def supply(self, rows):
        keys = {self.issuer: self.key}
        for row in rows:
            issuer = row["evidenceJWT"]["iss"]
            key = keys.setdefault(issuer, ec.generate_private_key(ec.SECP256R1()))
            install_claim(self.session, row, key)
        self.database_key = keys[scope_uri([UID, "Database"])]
        enroll_keys(
            self.enrollment,
            [({"evidenceJWT": {"iss": issuer}}, key) for issuer, key in keys.items()],
        )
        self.sign(
            self.enrollment / "cold-worker.jwt",
            dict(
                descriptor=self.digest,
                targetUid=UID,
                workerUid="worker-1",
                image=IMAGE,
                namespace=NS,
                secret=NAME,
                object=dict(uid=NAME + "-uid", resourceVersion="9"),
                cache="absent",
                result="pulled",
                source="live-worker",
            ),
        )

    def ledger(self, rows, *, foreign=False):
        sign_ledger(
            self.enrollment, self.digest, self.database_key, rows, foreign=foreign
        )

    def authorize(self, step, preview):
        for guard in preview["admission"]:
            guard["metadata"].update(uid="guard", generation=1)
            guard["status"] = dict(observedGeneration=1, typeChecking={})
            self.guards[guard["metadata"]["name"], guard["kind"]] = guard
        claim = step + "-dispatch"
        data = {k: v for k, v in preview.items() if k not in ("job", "admission")}
        self.approved[step] = dict(data, writerUid=WRITERS[step].uid)
        self.enroll_claim(
            WRITERS[step].token,
            claim,
            self.grant[step]["claimUid"],
            "4",
            self.approved[step],
        )

    def enroll_claim(self, token, name, uid, version, data):
        approval = Claim(token, name, uid, version, data)
        self.approvals[name] = approval
        self.claims[name] = approval.current

    def seal_claim(self, cmd):
        name = cmd[10] if len(cmd) > 10 else ""
        self.seal_attempts.append(name)
        approval = self.approvals.get(name)
        if (
            not approval
            or name in self.patches
            or not approval.seal(cmd, self.claims.get(name))
        ):
            return None
        self.patches.append(name)
        return self.claims[name]

    def permitted(self, step, body):
        name = step + "-dispatch"
        claim = self.claims.get(name)
        grant = self.grant[step]
        return (
            claim is not None
            and claim["immutable"] is True
            and self.patches.count(name) == 1
            and claim["metadata"]["uid"] == grant["claimUid"]
            and claim["metadata"]["namespace"] == NS
            and claim["metadata"]["name"] == name
            and claim["data"] == self.approved[step]
            and claim["data"]["writerUid"] == grant["writerUid"] == WRITERS[step].uid
            and claim["data"]["attempt"] == grant["attempt"]
            and claim["data"]["requestDigest"] == "sha256:" + sha256(body).hexdigest()
            and self.api.cluster_uid
            == self.grant["targetUid"]
            == claim["data"]["targetUid"]
            and self.digest == self.grant["descriptor"] == claim["data"]["descriptor"]
            and "perfeng-checkout-439-" + step not in self.jobs
        )

    def witness(self, step):
        claim = self.claims[step + "-dispatch"]
        name = "perfeng-checkout-439-" + step
        event = self.audit[name]
        assert (
            event["requestObject"]["metadata"]["annotations"]["perfeng.io/attempt"]
            == claim["data"]["attempt"]
        )
        self.sign(
            self.session / "evidence" / f"{step}.audit.jwt",
            dict(
                targetUid=self.api.cluster_uid,
                descriptor=self.digest,
                claimUid=claim["metadata"]["uid"],
                requestDigest=claim["data"]["requestDigest"],
                writerUid=event["user"]["uid"],
                job=name,
                namespace=NS,
                source=event["apiVersion"],
                stage=event["stage"],
                verb=event["verb"],
                code=event["responseStatus"]["code"],
                jobUid=event["responseObject"]["metadata"]["uid"],
            ),
        )

    def post_job(self, cmd, body):
        self.posts.append(body)
        actor = credential(cmd)
        if cmd[-1] != JOBS or not actor or not self.permitted(actor, body):
            self.denied += 1
            return subprocess.CompletedProcess(cmd, 0, b"403")
        job = stored_job(json.loads(body), str(uuid4()))
        name = job["metadata"]["name"]
        template = job["spec"]["template"]
        del (
            template["metadata"]["creationTimestamp"],
            template["spec"]["serviceAccount"],
        )
        for field in ("job-name", "batch.kubernetes.io/job-name"):
            template["metadata"]["labels"][field] = name
        template["spec"]["containers"][0]["imagePullPolicy"] = "IfNotPresent"
        self.audit[name] = job_create_event(
            json.loads(body), job, dict(uid=WRITERS[actor].uid)
        )
        self.jobs[name] = job
        if self.response == "prompt":
            self.witness(actor)
        if self.response != "lost":
            return subprocess.CompletedProcess(cmd, 0, b"201")
        return subprocess.CompletedProcess(cmd, 1, b"", b"")

    def run(self, cmd, **kwargs):
        if cmd[0] == "psql":
            if self.bad == "login-error" and kwargs["env"]["PGUSER"] != "postgres":
                raise subprocess.CalledProcessError(2, cmd, stderr=b"private-database")
            return subprocess.CompletedProcess(
                cmd, 0, self.sql(kwargs["env"], cmd[-1]).encode()
            )
        if cmd[0] == "curl" and "--data-binary" in cmd:
            return self.post_job(cmd, kwargs["input"])
        if cmd[0] != "kubectl" or cmd[6] == "config":
            return self.original(cmd, **kwargs)
        if "patch" in cmd:
            sealed = self.seal_claim(cmd)
            if sealed is None:
                return subprocess.CompletedProcess(cmd, 1, b"")
            return subprocess.CompletedProcess(cmd, 0, json.dumps(sealed).encode())
        if cmd[6:8] == ["get", "--raw"]:
            name = cmd[8].rsplit("/", 1)[-1]
            assert name in {
                "perfeng-checkout-439-" + step for step in (*STEPS, "migration")
            }
            assert cmd[8] == f"/apis/batch/v1/namespaces/perf-platform/jobs/{name}"
            if name not in self.jobs:
                raise subprocess.CalledProcessError(1, cmd)
            self.verifications.append(name)
            obj = self.jobs[name]
        else:
            obj = self.kube(cmd)
        return subprocess.CompletedProcess(
            cmd, 0, json.dumps(obj).encode() if obj else b""
        )

    def kube(self, cmd):
        if cmd[6] == "auth":
            config = Path(cmd[cmd.index("--kubeconfig") + 1])
            token = json.loads(config.read_bytes())["users"][0]["user"]["token"]
            step = next((k for k, v in WRITERS.items() if v.token == token), None)
            actor = step + "-writer" if step else "stage-observer"
            return dict(
                status=dict(
                    userInfo=dict(
                        username="system:serviceaccount:perf-platform:" + actor,
                        uid=WRITERS[step].uid
                        if step
                        else "observer-uid"
                        if token == "test-token"
                        else "unknown",
                    )
                )
            )
        i = cmd.index("get")
        resource, name = cmd[i + 1 : i + 3]
        if resource == "serviceaccounts":
            return dict(
                kind="ServiceAccount",
                metadata=dict(name=name, namespace=NS, uid="writer-uid"),
            )
        if resource == "namespaces":
            return self.apps.get(
                name, dict(kind="Namespace", metadata=dict(name=name, uid=UID))
            )
        if resource == "node":
            return dict(metadata=dict(uid="worker-1"))
        if resource == "statefulset":
            obj = self.states[name]
            return dict(
                obj, status=dict(obj["status"], readyReplicas=int(self.bad != "ready"))
            )
        if resource == "applications.argoproj.io":
            return self.apps[name]
        if resource == "configmap":
            return self.claims[name]
        if resource == "jobs.batch":
            return self.jobs.get(name)
        kind = (
            "ValidatingAdmissionPolicyBinding"
            if "bindings" in resource
            else "ValidatingAdmissionPolicy"
        )
        return self.guards[name, kind]

    def sql(self, env, sql):
        assert env["PGSSLMODE"] == "verify-full" and env["PGHOST"] == DB["tlsHost"]
        assert (
            env["PGREQUIREAUTH"] == "scram-sha-256" and env["PGHOSTADDR"] == "127.0.0.1"
        )
        user = env["PGUSER"]
        if user == "postgres":
            if "count(*)" in sql:
                if self.bad == "foreign":
                    return "1"
                return "0|0" if "pg_database" in sql else "0"
            assert "pg_control_system()" in sql
            return (
                "other"
                if self.bad == "database"
                else "7590053841817606305|16413|10.0.0.6|5432"
            )
        if "pg_get_userbyid" in sql:
            return ("other" if self.bad == "owner" else user) + "|t|f|t|t"
        create = "f" if user == "perfeng_runtime" and self.bad != "privilege" else "t"
        tls = "f" if self.bad == user else "t"
        return f"{user}|{user}|{env['PGDATABASE']}|{tls}|TLSv1.3|t|{create}|f|f"
