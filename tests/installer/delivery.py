"""Owner handoffs for the recorded single-session wheel install."""

from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import ec
from acquisition_wire import certificate
from activation.session import save
from activation.stage import SERVER, enroll_keys, install_claim, scope_uri
from installer.laptop import exercise
from installer.reader import IMAGE, NAME, NS
from preparation.controllers import PREFIX
from preparation.wire import DB
from storage.first_delivery import seal

TLS = PREFIX + "postgres-server-tls"
AUTH = "perfeng-postgres-auth"
STEP = "database-roles"


def writer(w, path, token):
    config = json.loads((w.session / "workloads/kubeconfig").read_bytes())
    config["users"][0]["user"]["token"] = token
    save(w.session / path, config)


def database(w):
    directory = w.session / "database"
    directory.mkdir(mode=0o700)
    writer(w, "database/writer.kubeconfig", "database")
    (w.enrollment / "database-writer.uid").write_text("db-uid")
    pem = certificate(directory, names="DNS:" + DB["tlsHost"]).read_bytes()
    key, cert = pem.split(b"-----BEGIN CERTIFICATE-----")
    (directory / "tls.key").write_bytes(key)
    ca = b"-----BEGIN CERTIFICATE-----" + cert
    for name in ("tls.crt", "ca.crt"):
        (directory / name).write_bytes(ca)
    (directory / "password").write_bytes(b"synthetic-input")
    (directory / "preparation.pgpass").touch(mode=0o600)
    w.destination = dict(DB, tlsCaDigest="sha256:" + sha256(ca).hexdigest())
    save(
        w.enrollment / "migration-destination.json",
        dict(
            targetUid=w.api.cluster_uid,
            destination=w.destination,
            schemaVersion=2,
            jobControllerUid="controller",
        ),
    )


def storage(w, row):
    scope = dict(
        descriptor=w.digest,
        targetUid=w.api.cluster_uid,
        requirementDigest=row["requirementDigest"],
        namespace=NS,
        secretName=SERVER,
        secretKey="s3.json",
    )
    data = dict(
        actor="system:serviceaccount:perf-platform:perfeng-e3-secret-writer",
        actorUID="storage-uid",
        attempt="one",
        packageVersion="v1",
        secretName=SERVER,
        secretKey="s3.json",
    )
    w.claims["e3-first-create"] = dict(immutable=True, data=data)
    w.claims["e3-server-dispatch"] = dict(
        metadata=dict(
            name="e3-server-dispatch", uid="storage-claim", resourceVersion="9"
        ),
        data={**scope, **data},
        immutable=False,
    )
    files = {"s3.json": json.dumps({"identities": [{"name": "synthetic"}]})}
    seal(
        w.session / "foundations",
        w.enrollment / "first-create",
        dict(scope=scope, packageVersion="v1", files=files),
    )
    writer(w, "foundations/storage.kubeconfig", "storage")
    return files


def attest(w, row, stage):
    req = row["requirement"]
    name = req["name"]
    identity = dict(uid=w.api.objects[name][1], resourceVersion=w.api.versions[name])
    consumers = [
        c
        for c in req["consumers"]
        if c["stage"] == "foundations" or stage == "preparation" and c["stage"] == stage
    ]
    scope = dict(
        schemaVersion=1,
        descriptor=w.digest,
        targetUid=w.api.cluster_uid,
        stage=stage,
        requirementDigest=row["requirementDigest"],
        object=identity,
        consumers=consumers,
    )
    issuer = scope_uri([w.api.cluster_uid, req["role"]])
    claims = dict(
        iss=issuer,
        aud="https://github.com/stanimirivanov/perfeng-deploy#verify-stage",
        sub=scope_uri(scope),
    )
    if "evidenceScope" in row:
        assert row["evidenceScope"] == scope
    install_claim(w.session, dict(row, evidenceJWT=claims), w.keys[issuer])


def foundations(w, report, call):
    directory = w.session / "foundations"
    directory.mkdir(mode=0o700)
    rows = {r["requirement"]["name"]: r for r in report["rows"]}
    ids = {
        m["name"]: m["uid"] for m in report["members"] if m["name"].startswith(PREFIX)
    }
    for name in ids:
        app = w.apps[name]
        app["metadata"]["resourceVersion"] = "15"
        app["status"] = dict(
            sync=dict(
                status="OutOfSync", revision=app["spec"]["source"]["targetRevision"]
            )
        )
    w.project = dict(
        apiVersion="argoproj.io/v1alpha1",
        kind="AppProject",
        metadata=dict(
            name=w.cluster.root["spec"]["project"],
            namespace="argocd",
            uid="project-uid",
        ),
        spec=w.cluster.phase,
    )
    path = w.enrollment / "activation.json"
    save(
        path,
        dict(json.loads(path.read_bytes()), phase="foundations", spec=w.cluster.phase),
    )
    save(
        w.enrollment / "foundations.json",
        dict(
            descriptor=w.digest,
            targetUid=w.api.cluster_uid,
            applications=ids,
            syncAttempts={name: str(uuid4()) for name in ids},
            attempt="one",
            packageVersion="v1",
            syncUid="foundation-uid",
            storageUid="storage-uid",
            forwardPort=15432,
        ),
    )
    w.keys = {
        scope_uri(
            [w.api.cluster_uid, r["requirement"]["role"]]
        ): ec.generate_private_key(ec.SECP256R1())
        for r in rows.values()
    }
    w.keys[w.issuer] = w.key
    enroll_keys(
        w.enrollment,
        [(dict(evidenceJWT=dict(iss=i)), key) for i, key in w.keys.items()],
    )
    database(w)
    for name, item in ((TLS, "tls"), (AUTH, "password")):
        w.granted = name
        result = call("deliver-postgres-" + item)
        assert result["name"] == name
        for key, data in w.secrets[name]["data"].items():
            assert b64decode(data) == (w.session / "database" / key).read_bytes()
        attest(w, result["row"], "foundations")
    writer(w, "foundations/sync.kubeconfig", "foundation")
    return rows[SERVER]


def advance(w, laptop, call, report, record):
    env, commands = laptop
    session = w.session
    env["OPENSSL"] = shutil.which("openssl")
    row = foundations(w, report, call)
    before = w.reads + len(w.api.calls)
    exercise(
        commands["sync-postgres"],
        session.parent,
        env,
        refused="stage evidence incomplete",
    )
    assert not w.syncs
    record("missing_server_syncs", len(w.syncs))
    w.control_reads = w.reads + len(w.api.calls) - before
    files = storage(w, row)
    result = converge(w, call, row, files, record)
    if w.pace == "expired":
        w.pace = "immediate"
        recovered = json.loads(
            exercise(commands["sync-seaweedfs"], session.parent, env)
        )
        assert (
            recovered["status"] == "already complete"
            and recovered["readiness"]["ready"]
        )
        assert len(w.syncs) == 2 and not w.posts
    elif result:
        record("verified", "foundations")
        check_restart(w, laptop, result, record)
        prepare(w, laptop, call, result, record)


def converge(w, call, row, files, record):
    before = w.reads + len(w.api.calls)
    start = len(w.journey.steps)
    w.granted = SERVER
    assert call("deliver-seaweedfs")["name"] == SERVER
    assert b64decode(w.secrets[SERVER]["data"]["s3.json"]) == files["s3.json"].encode()
    attest(w, row, "foundations")
    w.granted = PREFIX + "postgres"
    expected = "unacknowledged" if w.pace == "immediate" else "submitted"
    assert call("sync-postgres")["status"] == expected
    w.granted = PREFIX + "seaweedfs"
    refusal = {
        "expired": "wait budget",
        "failed": "original foundation sync",
        "drift": "Ready foundations",
    }.get(w.pace)
    result = call("sync-seaweedfs", refusal)
    steps = w.journey.steps[start:]
    assert steps == [
        "deliver-seaweedfs",
        "sync-postgres",
        "sync-seaweedfs" + (":refused" if refusal else ""),
    ]
    assert w.creates.count(SERVER) == 1 and SERVER in w.secrets
    assert not w.posts and "database-roles-dispatch" not in w.patches
    reads = w.reads + len(w.api.calls) - before
    record("foundation_reads", reads)
    record("foundation_ms", sum(w.journey.elapsed[start:]))
    if w.pace == "failed":
        assert w.syncs == [PREFIX + "postgres"] and not w.states
    else:
        assert w.syncs == [PREFIX + "postgres", PREFIX + "seaweedfs"]
        assert set(w.states) == {"postgres", "seaweedfs"}
        assert (
            reads
            == {"immediate": 76, "delayed": 86, "expired": 104, "drift": 83}[w.pace]
        )
    if refusal:
        assert (
            result is None and not (w.session / "foundations/readiness.json").exists()
        )
    else:
        assert result["status"] == expected and result["readiness"]["ready"]
    return result


def check_restart(w, laptop, result, record):
    """Separate fresh-process recovery from routine calls and their read totals."""
    env, commands = laptop
    before = w.reads + len(w.api.calls)
    sql = w.sql_reads
    for child in ("postgres", "seaweedfs"):
        raw = exercise(commands["sync-" + child], w.session.parent, env)
        recovered = json.loads(raw)
        assert recovered["status"] == "already complete"
    assert recovered["readinessDigest"] == result["readinessDigest"]
    assert w.syncs == [PREFIX + "postgres", PREFIX + "seaweedfs"]
    assert not w.posts
    w.recovery_reads = w.reads + len(w.api.calls) - before
    w.recovery_sql = w.sql_reads - sql
    record("sync_recovery_reads", w.recovery_reads)
    record("sync_recovery_sql", w.recovery_sql)


def preview(w, env):
    attempt = str(uuid4())
    cmd = [
        str(Path(env["INSTALL_ENV"]) / "bin/python"),
        "-m",
        "handoff",
        STEP,
        str(w.session / "anonymous"),
        w.digest,
        "--checkout-enrollment",
        str(w.enrollment),
        "--registration",
        str(w.session / "workloads/registration.json"),
        "--attempt",
        attempt,
        "--evidence",
        str(w.session / "evidence"),
    ]
    result = subprocess.run(
        cmd, cwd=w.session.parent, env=env, capture_output=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["targetUid"] == w.api.cluster_uid and report["attempt"] == attempt
    return report


def prepare(w, laptop, call, result, record):
    env, commands = laptop
    uid = w.api.cluster_uid
    for name in (
        NAME,
        "perfeng-control-plane-database",
        "perfeng-checkout-439-keycloak-db",
        PREFIX + "postgres-ca",
    ):
        assert name not in w.api.objects
        w.api.objects[name] = (
            "configmaps" if name.endswith("-ca") else "secrets",
            name + "-uid",
        )
        w.api.versions[name] = "9"
    env["INPUT_STAGE"] = "preparation"
    plan = call("stage-inputs", "due inputs")
    for row in plan["rows"]:
        if row["status"] != "future":
            attest(w, row, "preparation")
    save(
        w.enrollment / "first-create" / (uid + ".worker.json"),
        dict(name="worker", uid="worker-1"),
    )
    w.sign(
        w.enrollment / "cold-worker.jwt",
        dict(
            descriptor=w.digest,
            targetUid=uid,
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
    reviewed = preview(w, env)
    w.grant = dict(
        targetUid=uid,
        descriptor=w.digest,
        destination=w.destination,
        forwardPort=15432,
        readinessDigest=result["readinessDigest"],
    )
    w.grant[STEP] = dict(
        attempt=reviewed["attempt"], writerUid=STEP + "-uid", claimUid=str(uuid4())
    )
    w.grant["keycloak-database"] = dict(attempt=str(uuid4()))
    save(w.enrollment / "preparation.json", w.grant)
    (w.session / "preparation").mkdir()
    writer(w, "preparation/" + STEP + ".kubeconfig", STEP)
    w.authorize(STEP, reviewed)
    before = w.reads + len(w.api.calls)
    controls(w, env, commands[STEP])
    w.control_reads += w.reads + len(w.api.calls) - before
    record("refused_job_posts", len(w.posts))
    record("refused_job_seals", w.patches.count(STEP + "-dispatch"))
    status = call(STEP)
    assert (
        status["status"] == "verified"
        and status["observedUid"] == w.jobs[PREFIX + STEP]["metadata"]["uid"]
    )
    record_effects(w, reviewed, record)


def record_effects(w, reviewed, record):
    assert w.patches == ["e3-server-dispatch", STEP + "-dispatch"]
    assert w.posts == [
        (json.dumps(reviewed["job"], sort_keys=True, indent=2) + "\n").encode()
    ]
    assert w.verifications == [PREFIX + STEP]
    assert w.private_reads == [TLS, AUTH] and list(w.secrets) == [TLS, AUTH, SERVER]
    assert w.syncs == [PREFIX + "postgres", PREFIX + "seaweedfs"]
    record("verified", STEP)
    for name, count in dict(
        secret_creates=len(w.secrets),
        private_reads=len(w.private_reads),
        claim_seals=len(w.patches),
        sync_patches=len(w.syncs),
        job_posts=len(w.posts),
        job_checks=len(w.verifications),
        controller_effects=len(w.states),
        sql_reads=w.sql_reads - w.recovery_sql,
        stage_reads=w.reads
        + len(w.api.calls)
        - w.start_reads
        - w.control_reads
        - w.recovery_reads,
        control_reads=w.control_reads,
    ).items():
        record(name, count)


def controls(w, env, command):
    def refuse(message):
        exercise(command, w.session.parent, env, refused=message)
        assert (
            not w.jobs
            and not w.posts
            and w.patches == ["e3-server-dispatch"]
            and not w.claims[STEP + "-dispatch"]["immutable"]
        )

    path = w.session / "foundations/readiness.json"
    original = path.read_bytes()
    path.rename(path.with_suffix(".held"))
    refuse("readiness")
    path.write_bytes(original + b" ")
    refuse("readiness")
    path.unlink()
    path.with_suffix(".held").rename(path)
    uid = w.api.cluster_uid
    w.api.cluster_uid = "other"
    refuse("registered UID")
    w.api.cluster_uid = uid
    for obj, key, value, message in (
        (
            w.apps[PREFIX + "postgres"]["status"]["sync"],
            "revision",
            "other",
            "original foundation sync",
        ),
        (w.states["postgres"]["metadata"], "uid", "replacement", "readiness"),
        (w.states["seaweedfs"]["status"], "readyReplicas", 0, "Ready foundations"),
    ):
        old = obj[key]
        obj[key] = value
        refuse(message)
        obj[key] = old
    check_replacement(w, refuse)
    ca = w.session / "database/ca.crt"
    original = ca.read_bytes()
    ca.write_bytes(b"other trust anchor")
    refuse("enrolled CA")
    ca.write_bytes(original)
    w.bad = "destination"
    refuse("enrolled PostgreSQL destination")
    w.bad = ""


def check_replacement(w, refuse):
    for child in ("postgres", "seaweedfs"):
        app = w.apps[PREFIX + child]
        state = app["status"]["operationState"]
        operation = state["operation"]
        original_info = operation["info"]
        operation["info"] = [{"name": "foundation-attempt", "value": str(uuid4())}]
        app["metadata"]["resourceVersion"] = "24"
        refuse("original foundation sync")
        operation["info"] = original_info
        history = app["status"]["history"]
        history[0]["id"] = 1
        refuse("original foundation sync")
        history[0]["id"] = 0
