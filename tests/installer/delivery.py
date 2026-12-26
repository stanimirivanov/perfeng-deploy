"""Owner handoffs for the recorded single-session wheel install."""

from base64 import b64decode
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import secrets
import shutil
import subprocess
from tempfile import TemporaryDirectory
from uuid import uuid4

from acquisition_wire import certificate
from activation.session import save
from activation.stage import SERVER
from installer.owners import (
    attest,
    check_owners,
    check_worklist,
    enroll,
    maintained_inputs,
)
from installer.laptop import exercise
from installer.reader import NS
from installer.deliveries import supply
from installer.worker import pull
from time import monotonic
from preparation.controllers import PREFIX
from preparation.wire import DB, WRITERS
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
    # Storage keeps the matching client pair private until preparation.
    w.bootstrap = {
        "access-key": secrets.token_hex(10),
        "secret-key": secrets.token_hex(),
    }
    identity = dict(
        name="bootstrap",
        credentials=[
            dict(
                accessKey=w.bootstrap["access-key"], secretKey=w.bootstrap["secret-key"]
            )
        ],
    )
    files = {"s3.json": json.dumps({"identities": [identity]})}
    w.enroll_storage({**scope, **data}, files["s3.json"])
    seal(
        w.session / "foundations",
        w.enrollment / "first-create",
        dict(scope=scope, packageVersion="v1", files=files),
    )
    writer(w, "foundations/storage.kubeconfig", "storage")
    return files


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
    enroll(w, rows)
    database(w)
    for name, item in ((TLS, "tls"), (AUTH, "password")):
        w.granted = name
        result = call("deliver-postgres-" + item)
        assert result["name"] == name
        for key, data in w.secrets[name]["data"].items():
            assert b64decode(data) == (w.session / "database" / key).read_bytes()
        attest(w, result["row"], "foundations")
    admin = b64decode(w.secrets[AUTH]["data"]["password"]).decode()
    (w.session / "database/preparation.pgpass").write_text(
        f"{w.destination['tlsHost']}:15432:perfeng:postgres:{admin}\n"
    )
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
        checkpoint = original_checkpoint(w, result)
        record("verified", "foundations")
        with isolated_session(w, env) as recovery:
            reviewed = prepare(w, laptop, call, result, record)
            if w.login_fault:
                check_login_refusal(w, call, record)
                return
            consume(w, call, reviewed, result, checkpoint)
            assert sorted(w.role_logins) == ["perfeng_migration", "perfeng_runtime"]
            for user in w.role_logins:
                record("role_login", user)
            record("verified", "original readiness consumed")
            record("verified", STEP)
            check_restart(w, (recovery, commands), result, record)
        record_effects(w, record)


@contextmanager
def isolated_session(w, env):
    """Keep control writes private and preserve the stage-specific owner assertions."""
    with TemporaryDirectory(dir=w.session.parent) as tmp:
        isolated = shutil.copytree(w.session, Path(tmp) / "control", symlinks=True)
        yield env | {"CHECKOUT_SESSION": str(isolated)}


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
    with w.measure_sql("foundation"):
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


def original_checkpoint(w, result):
    """Check the final sync's durable output before any later process can supply it."""
    path = w.session / "foundations/readiness.json"
    assert path.is_file() and not path.is_symlink(), (
        "missing original readiness checkpoint"
    )
    raw = path.read_bytes()
    assert "sha256:" + sha256(raw).hexdigest() == result["readinessDigest"], (
        "altered original readiness checkpoint"
    )
    report = json.loads(raw)
    assert report == result["readiness"]
    assert report["descriptor"] == w.digest and report["targetUid"] == w.api.cluster_uid
    grant = json.loads((w.enrollment / "foundations.json").read_bytes())
    assert {
        name: app["attempt"] for name, app in report["applications"].items()
    } == grant["syncAttempts"]
    stat = path.stat()
    return raw, stat.st_dev, stat.st_ino, stat.st_ctime_ns


def check_restart(w, laptop, result, record):
    """Separate fresh-process recovery from routine calls and their read totals."""
    env, commands = laptop
    before = w.reads + len(w.api.calls)
    effects = (list(w.posts), list(w.patches))
    for child in ("postgres", "seaweedfs"):
        start = monotonic()
        with w.measure_sql("recovery_" + child):
            raw = exercise(commands["sync-" + child], w.session.parent, env)
        record("recovery_ms", int((monotonic() - start) * 1000))
        recovered = json.loads(raw)
        assert recovered["status"] == "already complete"
        record("verified", "recovery sync-" + child)
    assert recovered["readinessDigest"] == result["readinessDigest"]
    assert recovered["readiness"] == result["readiness"]
    assert w.syncs == [PREFIX + "postgres", PREFIX + "seaweedfs"]
    assert (w.posts, w.patches) == effects
    w.recovery_reads = w.reads + len(w.api.calls) - before
    record("sync_recovery_reads", w.recovery_reads)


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


def approve(w, reviewed, result):
    uid = w.api.cluster_uid
    w.grant = dict(
        targetUid=uid,
        descriptor=w.digest,
        destination=w.destination,
        forwardPort=15432,
        readinessDigest=result["readinessDigest"],
    )
    w.grant[STEP] = dict(
        attempt=reviewed["attempt"], writerUid=WRITERS[STEP].uid, claimUid=str(uuid4())
    )
    w.grant["keycloak-database"] = dict(attempt=str(uuid4()))
    save(w.enrollment / "preparation.json", w.grant)
    (w.session / "preparation").mkdir()
    writer(w, "preparation/" + STEP + ".kubeconfig", WRITERS[STEP].token)
    w.authorize(STEP, reviewed)


def provide(w, env, record):
    start = monotonic()
    metadata = supply(w, env["RECORDED_API"], w.registry_auth, record)
    record("delivery_ms", int((monotonic() - start) * 1000))
    record("owner_posts", len(w.resources.posts))
    record("owner_effects", len(w.resources.objects))
    record("verified", "owner deliveries")
    start = monotonic()
    observation = pull(w, env["RECORDED_API"], metadata, record)
    record("pull_ms", int((monotonic() - start) * 1000))
    record("owner_reads", len(w.resources.reads))
    record("verified", "cold pull")
    return observation


def prepare(w, laptop, call, result, record):
    env, commands = laptop
    observation = provide(w, env, record)
    env["INPUT_STAGE"] = "preparation"
    plan = call("stage-inputs")
    check_worklist(plan["rows"], "preparation", maintained_inputs())
    assert plan["eligible"] and not plan["refresh"]
    record("verified", "preparation worklist")
    start = monotonic()
    reviewed = preview(w, env)
    record("verified", "roles preview")
    approve(w, reviewed, result)
    record("approval_ms", int((monotonic() - start) * 1000))
    record("verified", "roles approval")
    check_owners(w, laptop, plan, observation, record)
    before = w.reads + len(w.api.calls)
    controls(w, env, commands[STEP])
    w.control_reads += w.reads + len(w.api.calls) - before
    record("refused_job_posts", len(w.posts))
    record("refused_job_seals", w.patches.count(STEP + "-dispatch"))
    return reviewed


def consume(w, call, reviewed, result, checkpoint):
    assert original_checkpoint(w, result) == checkpoint
    with w.measure_sql("roles"):
        status = call(STEP)
    assert (
        status["status"] == "verified"
        and status["observedUid"] == w.jobs[PREFIX + STEP]["metadata"]["uid"]
    )
    assert original_checkpoint(w, result) == checkpoint
    assert w.seal_attempts == w.patches == ["e3-server-dispatch", STEP + "-dispatch"]
    assert w.posts == [
        (json.dumps(reviewed["job"], sort_keys=True, indent=2) + "\n").encode()
    ]
    event = w.audit[PREFIX + STEP]
    assert event["user"]["uid"] == w.grant[STEP]["writerUid"]
    assert event["responseObject"]["metadata"]["uid"] == status["observedUid"]
    assert w.verifications == [PREFIX + STEP]
    assert w.private_reads == [TLS, AUTH] and list(w.secrets) == [TLS, AUTH, SERVER]
    assert w.syncs == [PREFIX + "postgres", PREFIX + "seaweedfs"]


def record_effects(w, record):
    w.record_sql(record)
    for name, count in dict(
        secret_creates=len(w.secrets),
        storage_posts=w.storage_posts,
        unauthorized_storage_posts=w.storage_denials,
        storage_creates=w.creates.count(SERVER),
        private_reads=len(w.private_reads),
        claim_attempts=len(w.seal_attempts),
        claim_seals=len(w.patches),
        sync_patches=len(w.syncs),
        job_posts=len(w.posts),
        unauthorized_job_posts=w.denied,
        job_witnesses=len(w.audit),
        job_checks=len(w.verifications),
        controller_effects=len(w.states),
        stage_reads=w.reads
        + len(w.api.calls)
        - w.owner_reads
        - w.start_reads
        - w.control_reads
        - w.recovery_reads,
        control_reads=w.control_reads,
    ).items():
        record(name, count)


def controls(w, env, command):
    def refuse(case, message, settings=env):
        with w.measure_sql(case):
            exercise(command, w.session.parent, settings, refused=message)
        assert (
            not w.jobs
            and not w.posts
            and w.patches == ["e3-server-dispatch"]
            and not w.claims[STEP + "-dispatch"]["immutable"]
        )

    # Destructive controls never remove or restore the ordinary session's checkpoint.
    with isolated_session(w, env) as settings:
        path = Path(settings["CHECKOUT_SESSION"]) / "foundations/readiness.json"
        original = path.read_bytes()
        path.unlink()
        refuse("missing_readiness", "readiness", settings)
        path.write_bytes(original + b" ")
        refuse("altered_readiness", "readiness", settings)
    uid = w.api.cluster_uid
    w.api.cluster_uid = "other"
    refuse("target", "registered UID")
    w.api.cluster_uid = uid
    for case, obj, key, value, message in (
        (
            "revision",
            w.apps[PREFIX + "postgres"]["status"]["sync"],
            "revision",
            "other",
            "original foundation sync",
        ),
        (
            "replacement",
            w.states["postgres"]["metadata"],
            "uid",
            "replacement",
            "readiness",
        ),
        (
            "unready",
            w.states["seaweedfs"]["status"],
            "readyReplicas",
            0,
            "Ready foundations",
        ),
    ):
        old = obj[key]
        obj[key] = value
        refuse(case, message)
        obj[key] = old
    check_replacement(w, refuse)
    ca = w.session / "database/ca.crt"
    original = ca.read_bytes()
    ca.write_bytes(b"other trust anchor")
    refuse("ca", "enrolled CA")
    ca.write_bytes(original)
    w.bad = "destination"
    refuse("destination", "enrolled PostgreSQL destination")
    w.bad = ""


def check_replacement(w, refuse):
    for child in ("postgres", "seaweedfs"):
        app = w.apps[PREFIX + child]
        state = app["status"]["operationState"]
        operation = state["operation"]
        original_info = operation["info"]
        operation["info"] = [{"name": "foundation-attempt", "value": str(uuid4())}]
        app["metadata"]["resourceVersion"] = "24"
        refuse(child + "_attempt", "original foundation sync")
        operation["info"] = original_info
        history = app["status"]["history"]
        history[0]["id"] = 1
        refuse(child + "_history", "original foundation sync")
        history[0]["id"] = 0


def check_login_refusal(w, call, record):
    with w.measure_sql("denied"):
        call(STEP, "[database-login]")
    job = w.jobs[PREFIX + STEP]
    uid = job["metadata"]["uid"]
    with w.measure_sql("readback"):
        call(STEP, "[database-login]")
    with w.measure_sql("successor"):
        call("keycloak-database", "[database-login]")
    assert w.jobs[PREFIX + STEP]["metadata"]["uid"] == uid
    assert w.audit[PREFIX + STEP]["responseObject"]["metadata"]["uid"] == uid
    assert w.verifications == [PREFIX + STEP] * 3
    assert sum(w.sql_cases.values()) == w.sql_reads
    assert w.claims[STEP + "-dispatch"]["immutable"]
    assert w.patches == ["e3-server-dispatch", STEP + "-dispatch"]
    assert len(w.posts) == len(w.jobs) == 1
    assert "keycloak-database-dispatch" not in w.claims
    record("denied_probes", w.sql_cases["denied"])
    record("readback_probes", w.sql_cases["readback"])
    record("successor_probes", w.sql_cases["successor"])
    record("roles_posts", len(w.posts))
    record("roles_seals", w.patches.count(STEP + "-dispatch"))
