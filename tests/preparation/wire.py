"""Simulate independent owner, API audit and SQL observations at process boundaries."""

from hashlib import sha256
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
from .release import selection, STEPS
from migration_wire import stored_job, job_create_event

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
        self.audit = {}
        self.jobs = {}
        self.claims = {}
        self.guards = {}
        self.posts = []
        self.patches = []
        self.bad = ""
        self.enroll()

    def enroll(self):
        self.grant = dict(
            targetUid=UID,
            descriptor=self.digest,
            destination=DB,
            forwardPort=15432,
            statefulSets={"postgres": "pg", "seaweedfs": "s3"},
        )
        (self.session / "preparation").mkdir()
        (self.session / "database").mkdir()
        (self.session / "database/ca.crt").write_bytes(b"test-ca")
        for step in STEPS:
            self.grant[step] = dict(
                writerUid=step + "-uid", claimUid=str(uuid4()), attempt=str(uuid4())
            )
            cfg = json.loads(
                (self.session / "activation/creator.kubeconfig").read_bytes()
            )
            cfg["users"][0]["user"]["token"] = step
            save(self.session / "preparation" / f"{step}.kubeconfig", cfg)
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
        self.claims[claim] = dict(
            metadata=dict(
                name=claim,
                namespace=NS,
                uid=self.grant[step]["claimUid"],
                resourceVersion="4",
            ),
            data=dict(data, writerUid=step + "-uid"),
            immutable=False,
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
                targetUid=UID,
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

    def run(self, cmd, **kwargs):
        if cmd[0] == "psql":
            return subprocess.CompletedProcess(
                cmd, 0, self.sql(kwargs["env"], cmd[-1]).encode()
            )
        if cmd[0] == "curl" and "--data-binary" in cmd:
            assert (
                cmd[-1]
                == "https://127.0.0.1:6443/apis/batch/v1/namespaces/perf-platform/jobs"
            )
            self.posts.append(kwargs["input"])
            job = stored_job(json.loads(kwargs["input"]), str(uuid4()))
            name = job["metadata"]["name"]
            template = job["spec"]["template"]
            del (
                template["metadata"]["creationTimestamp"],
                template["spec"]["serviceAccount"],
            )
            for field in ("job-name", "batch.kubernetes.io/job-name"):
                template["metadata"]["labels"][field] = name
            template["spec"]["containers"][0]["imagePullPolicy"] = "IfNotPresent"
            actor = name.removeprefix("perfeng-checkout-439-")
            self.audit[name] = job_create_event(
                json.loads(kwargs["input"]), job, dict(uid=actor + "-uid")
            )
            self.jobs[name] = job
            return subprocess.CompletedProcess(cmd, 1, b"", b"")
        if cmd[0] != "kubectl" or cmd[6] == "config":
            return self.original(cmd, **kwargs)
        if cmd[6:8] == ["get", "--raw"]:
            name = "perfeng-checkout-439-migration"
            assert cmd[8] == f"/apis/batch/v1/namespaces/perf-platform/jobs/{name}"
            if name not in self.jobs:
                raise subprocess.CalledProcessError(1, cmd)
            obj = self.jobs[name]
        else:
            obj = self.kube(cmd)
        return subprocess.CompletedProcess(
            cmd, 0, json.dumps(obj).encode() if obj else b""
        )

    def kube(self, cmd):
        if cmd[6] == "auth":
            token = json.loads(Path(cmd[2]).read_bytes())["users"][0]["user"]["token"]
            actor = token + "-writer" if token in STEPS else "stage-observer"
            return dict(
                status=dict(
                    userInfo=dict(
                        username="system:serviceaccount:perf-platform:" + actor,
                        uid=token + "-uid",
                    )
                )
            )
        if "patch" in cmd:
            name = cmd[cmd.index("configmap") + 1]
            self.patches.append(name)
            self.claims[name]["immutable"] = True
            return self.claims[name]
        i = cmd.index("get")
        resource, name = cmd[i + 1 : i + 3]
        if resource == "serviceaccounts":
            return dict(
                kind="ServiceAccount",
                metadata=dict(name=name, namespace=NS, uid="writer-uid"),
            )
        if resource == "namespaces":
            return dict(kind="Namespace", metadata=dict(name=name, uid=UID))
        if resource == "node":
            return dict(metadata=dict(uid="worker-1"))
        if resource == "statefulset":
            return dict(
                metadata=dict(
                    name=name,
                    namespace=NS,
                    generation=1,
                    uid=self.grant["statefulSets"][name],
                ),
                spec=dict(replicas=1),
                status=dict(
                    observedGeneration=1,
                    readyReplicas=int(self.bad != "ready"),
                    currentRevision="v1",
                    updateRevision="v1",
                ),
            )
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


def fresh(wire, step):
    """Start an independent interpreter with only the session and external API state."""
    import os
    import sys
    from importlib import resources

    directory = wire.session.parent / "independent"
    directory.mkdir()
    save(
        directory / "observed.json",
        dict(
            jobs=wire.jobs,
            claims=wire.claims,
            guards=list(wire.guards.values()),
            objects=wire.api.objects,
            versions=wire.api.versions,
        ),
    )
    paths = [
        str(Path(str(resources.files("handoff"))).resolve().parent),
        str(Path(__file__).resolve().parents[1]),
    ]
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from preparation.wire import resume_fixture; raise SystemExit(resume_fixture())",
            str(wire.session),
            step,
        ],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(paths)},
        cwd=directory,
        capture_output=True,
        timeout=45,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert (
        report["observedUid"]
        == wire.jobs["perfeng-checkout-439-" + step]["metadata"]["uid"]
    )
    assert report["destination"] == DB


def resume_fixture():
    from importlib import resources
    import sys
    import pytest
    from handoff.installer import main

    data = json.loads(Path("observed.json").read_bytes())
    w = Wire.__new__(Wire)
    w.session = Path(sys.argv[1])
    w.grant = json.loads((w.session / "enrollment/preparation.json").read_bytes())
    w.jobs = data["jobs"]
    w.claims = data["claims"]
    w.guards = {(g["metadata"]["name"], g["kind"]): g for g in data["guards"]}
    w.bad = ""
    w.posts = []
    w.patches = []
    w.api = Destination()
    w.api.cluster_uid = UID
    w.api.objects = data["objects"]
    w.api.versions = data["versions"]
    original = resources.files
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            resources,
            "files",
            lambda name: (
                w.session / "anonymous/packages"
                if name == "handoff.registry"
                else original(name)
            ),
        )
        recording_processes(patch, w.api)
        w.original = subprocess.run
        patch.setattr(subprocess, "run", w.run)
        status = main([sys.argv[2], sys.argv[1]])
        assert not w.posts and not w.patches
        return status
