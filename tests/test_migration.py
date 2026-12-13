"""Test installed migration recovery and the pending model against a recorder."""

import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from stat import S_IMODE
from threading import Barrier
from time import monotonic, sleep

import jwt
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import ec
from migration_ledger_model import (
    AttributionRefused,
    attribute_recorded_effect,
    job_audit_observation,
)
from migration_wire import (
    CLUSTER_PATH,
    CLIENT_ADDRESS,
    FENCE_PATH,
    NAME,
    OWNER_PATH,
    PATH,
    POD_UID,
    SERVER_ADDRESS,
    SELF_REVIEW_PATH,
    SQL,
    UID,
    VERSION,
    MigrationAPI,
    serve,
    stored_job,
)
from test_stage_verifier import (
    Destination,
    enroll_keys,
    input_row,
    install_claim,
    kubeconfig,
    recording_processes,
    scope_uri,
    staged_release,
)
from test_stage_verifier import checkout as checkout

from handoff.cli import main
from handoff.models import Record

IMAGE = "ghcr.io/stanimirivanov/perfeng-control-plane@sha256:" + "c" * 64
REVISION = "a" * 40
MIGRATION = "perfeng-checkout-439-migration"
NAMESPACE = "perf-platform"
JOB_CONTROLLER_UID = "job-controller-uid"
DATABASE_DESTINATION = {
    "database": "perfeng",
    "databaseOid": 16413,
    "schema": "perfeng_control",
    "serverAddress": SERVER_ADDRESS,
    "systemIdentifier": "7590053841817606305",
    "tlsCaDigest": "sha256:" + "d" * 64,
    "tlsHost": "postgres.perf-platform.svc.cluster.local",
    "tlsMode": "verify-full",
    "tlsPort": 5432,
}


def migration_release(*, include_member=True, image=IMAGE):
    value = staged_release()
    value.selection["runtimeTemplates"]["deployment"] = "unused-in-fixture"
    value.deliveries["inputs"].extend(
        [
            input_row("perfeng-control-plane-registry", "Secret", "Registry"),
            input_row("perfeng-control-plane-database", "Secret", "Database"),
            input_row("perfeng-checkout-439-postgres-ca", "ConfigMap", "Database"),
        ]
    )
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "control-plane", "namespace": NAMESPACE},
        "spec": {
            "template": {
                "spec": {"containers": [{"name": "control-plane", "image": IMAGE}]}
            }
        },
    }
    value.graph.append(
        Record("preparation", value.revision, "preparation", NAMESPACE, deployment)
    )
    job = yaml.safe_load(
        (Path(__file__).parents[1] / "release/preparation/migration.yaml").read_text()
    )
    job["metadata"]["annotations"] = {
        "perfeng.io/source-revision": REVISION,
        "perfeng.io/test-note": 'Résumé <input> & "quotes"',
    }
    job["spec"]["template"]["spec"]["containers"][0]["image"] = image
    if include_member:
        value.native.append(
            Record("named-preparation", value.revision, "preparation", NAMESPACE, job)
        )
    else:
        member_names = {
            "perfeng-control-plane-registry",
            "perfeng-control-plane-database",
            "perfeng-checkout-439-postgres-ca",
        }
        value.deliveries["inputs"] = [
            row for row in value.deliveries["inputs"] if row["name"] not in member_names
        ]
    return value


@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_invalid_stage_prevents_migration_preview(
    checkout, monkeypatch, tmp_path, capsys
):
    destination = Destination()
    recording_processes(monkeypatch, destination)
    target = kubeconfig(
        tmp_path,
        {
            "server": "https://unused.invalid",
            "certificate-authority-data": "test-ca",
        },
    )
    command = [
        "migration",
        *checkout,
        "--registration",
        target,
        "--evidence",
        str(tmp_path),
        "--attempt",
        "first",
        "--writer-uid",
        "writer-uid",
        "--ledger-digest",
        "sha256:" + "a" * 64,
    ]
    assert main(command) == 1
    result = capsys.readouterr()
    assert "preparation stage inputs blocked" in result.err
    assert not result.out
    assert {method for method, *_ in destination.calls} == {"GET"}


# A fresh process uses the real CLI and pinned kubectl/curl. As in the
# stage suite, the synthetic release uses test package enrollment and
# replaces only the external Sigstore verification process.
START_CLI = """
from importlib import resources
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic, sleep

from handoff.cli import main

enrollment = Path(sys.argv[sys.argv.index("--checkout-enrollment") + 1])
files = resources.files
resources.files = lambda module: (
    enrollment / "packages" if module == "handoff.registry" else files(module)
)
run = subprocess.run
def pause_at(gate, ready):
    pause = Path(gate)
    (pause / ready).touch()
    deadline = monotonic() + 15
    while not (pause / "decision").exists():
        if monotonic() > deadline:
            raise RuntimeError("timed out waiting for test decision")
        sleep(0.01)
    if (pause / "stop").exists():
        raise SystemExit(75)

def observe(args, **kw):
    if args[0] == os.environ["PERFENG_TEST_COSIGN"]:
        assert args[1:3] == ["verify-blob-attestation", "--offline"]
        return subprocess.CompletedProcess(args, 0)
    gate = os.environ.get("PERFENG_TEST_BEFORE_CREATE")
    if gate and args[0] == "/usr/bin/curl" and args[-1].endswith("/jobs"):
        pause_at(gate, "ready-to-send")
    result = run(args, **kw)
    gate = os.environ.get("PERFENG_TEST_AFTER_WRITER_REVIEW")
    if gate and args[0] == "/usr/bin/curl" and args[-1].endswith("/selfsubjectreviews"):
        assert result.returncode == 0 and result.stdout.splitlines()[-1:] == [b"201"]
        pause_at(gate, "identity-review-complete")
    return result
subprocess.run = observe
if "PERFENG_TEST_MIGRATION_RECORDER" in os.environ:
    from migration_dispatch_model import run as run_model

    raise SystemExit(run_model(
        main,
        sys.argv[1:],
        os.environ["PERFENG_TEST_MIGRATION_RECORDER"],
        os.environ["PERFENG_TEST_MIGRATION_CA_SHA256"],
    ))
raise SystemExit(main(sys.argv[1:]))
"""

CHECKSUM = sha256(SQL.encode()).hexdigest()
LEDGER = [{"version": VERSION, "sha256": CHECKSUM}]


def run_cli(
    directory,
    command,
    *,
    before_create=None,
    after_writer_review=None,
    recording_model=False,
):
    assert not list(directory.iterdir())
    env = {
        key: os.environ[key]
        for key in (
            "PATH",
            "PERFENG_TEST_COSIGN",
            "PYTHONPATH",
            "TMPDIR",
            "COVERAGE_PROCESS_CONFIG",
            "COVERAGE_FILE",
        )
        if key in os.environ
    }
    if recording_model:
        env["PYTHONPATH"] = os.pathsep.join(
            part for part in (str(Path(__file__).parent), env.get("PYTHONPATH")) if part
        )
        for key in (
            "PERFENG_TEST_MIGRATION_RECORDER",
            "PERFENG_TEST_MIGRATION_CA_SHA256",
        ):
            env[key] = os.environ[key]
    if before_create is not None:
        env["PERFENG_TEST_BEFORE_CREATE"] = str(before_create)
    if after_writer_review is not None:
        env["PERFENG_TEST_AFTER_WRITER_REVIEW"] = str(after_writer_review)
    return subprocess.run(
        [sys.executable, "-c", START_CLI, *command],
        capture_output=True,
        text=True,
        cwd=directory,
        env=env,
        timeout=30,
        check=False,
    )


def run_candidate_cli(
    directory,
    command,
    *,
    before_create=None,
    after_writer_review=None,
):
    return run_cli(
        directory,
        command,
        before_create=before_create,
        after_writer_review=after_writer_review,
        recording_model=True,
    )


def attribution_held(readback):
    return (
        readback.returncode == 1
        and not readback.stdout
        and readback.stderr.strip()
        == "handoff refused: migration ledger attribution is held pending Deploy review"
    )


def model_recovery(api, preview, command, readback):
    """Apply the proposed verdict only to records from the synthetic recorder."""
    if not attribution_held(readback):
        return readback
    assert api.job is not None
    observation = Path(command[command.index("--recover") + 1])
    enrollment = Path(command[command.index("--checkout-enrollment") + 1])
    pins = json.loads((enrollment / "migration-destination.json").read_bytes())
    proof = json.loads(observation.read_bytes())["result"]
    try:
        rows = attribute_recorded_effect(proof, preview, api.job, pins)
    except AttributionRefused as exc:
        return subprocess.CompletedProcess(readback.args, 1, "", str(exc))
    report = {
        "jobUid": proof["jobUid"],
        "state": "attributed-in-recorder",
        "ledger": rows,
    }
    return subprocess.CompletedProcess(readback.args, 0, json.dumps(report), "")


def parse_report(result):
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def writer_config(target_path):
    reader = target_path.parent / "kubeconfig"
    config = json.loads(reader.read_bytes())
    config["users"][0]["user"]["token"] = "writer-token"
    path = reader.with_name("writer")
    path.write_text(json.dumps(config))
    return path


def approved_stage(directory, distinct, command):
    result = run_cli(distinct, ["verify-stage", *command, "--stage", "preparation"])
    assert result.returncode == 1, result.stderr
    rows = json.loads(result.stdout)["rows"]
    keys = {}
    owners = []
    for row in rows:
        if "evidenceJWT" in row:
            role = row["requirement"]["role"]
            if role not in keys:
                keys[role] = ec.generate_private_key(ec.SECP256R1())
                owners.append((row, keys[role]))
            install_claim(directory, row, keys[role])
    enroll_keys(directory, owners)
    return keys["Database"]


@pytest.fixture
def wire(tmp_path, checkout, monkeypatch):
    if not shutil.which("kubectl"):
        pytest.skip("pinned kubectl required")
    api = MigrationAPI(tmp_path, CHECKSUM)
    cwd = tmp_path / "empty"
    cwd.mkdir()
    with serve(tmp_path, api) as cluster:
        monkeypatch.setenv("PERFENG_TEST_MIGRATION_RECORDER", cluster["server"])
        certificate = Path(cluster["certificate-authority"])
        monkeypatch.setenv(
            "PERFENG_TEST_MIGRATION_CA_SHA256",
            sha256(certificate.read_bytes()).hexdigest(),
        )
        target = Path(kubeconfig(tmp_path, cluster))
        forms = [
            *checkout,
            "--registration",
            str(target),
            "--evidence",
            str(tmp_path / "evidence"),
        ]
        (tmp_path / "evidence").mkdir()
        key = approved_stage(tmp_path, cwd, forms)
        ledger_digest = (
            "sha256:"
            + sha256(
                (json.dumps(LEDGER, sort_keys=True, indent=2) + "\n").encode()
            ).hexdigest()
        )
        args = [
            "migration",
            *forms,
            "--attempt",
            "first",
            "--writer-uid",
            "writer-uid",
            "--ledger-digest",
            ledger_digest,
        ]
        (tmp_path / "migration-destination.json").write_text(
            json.dumps(
                {
                    "schemaVersion": 2,
                    "targetUid": json.loads(target.read_bytes())["kubeSystemUid"],
                    "jobControllerUid": JOB_CONTROLLER_UID,
                    "destination": DATABASE_DESTINATION,
                }
            )
        )
        preview = parse_report(run_cli(cwd, args))
        assert "dispatchFence" not in preview and len(preview["admission"]) == 2
        assert not api.requests and not api.accepted and api.effects() == 0
        assert all(method == "GET" for method, _ in api.calls)
        grant = tmp_path / "authorization"
        enrollment = api.install(preview)
        grant.write_text(json.dumps(enrollment))
        recovery = grant.with_name("observation-authorization")
        recovery.write_text(json.dumps({"items": enrollment["items"]}))
        writer = writer_config(target)
        yield api, cwd, args, preview, grant, writer, key


def database_observation(file, preview, api, key, **overrides):
    audit_uid, audit = job_audit_observation(api.job_create_audit, preview)
    result = {
        "schemaVersion": 2,
        "jobUid": audit_uid,
        "destination": DATABASE_DESTINATION,
        "audit": audit,
        "pod": {
            "uid": POD_UID,
            "ip": CLIENT_ADDRESS,
            "namespace": NAMESPACE,
            "controller": {
                "apiVersion": "batch/v1",
                "kind": "Job",
                "name": NAME,
                "uid": api.job["metadata"]["uid"],
                "controller": True,
                "blockOwnerDeletion": True,
            },
            "createAudit": {
                "apiVersion": "audit.k8s.io/v1",
                "kind": "Event",
                "auditID": "872f302a-ce96-4fda-8a15-e80e508aec77",
                "level": "RequestResponse",
                "stage": "ResponseComplete",
                "verb": "create",
                "code": 201,
                "requestURI": f"/api/v1/namespaces/{NAMESPACE}/pods",
                "username": "system:serviceaccount:kube-system:job-controller",
                "creatorUid": JOB_CONTROLLER_UID,
                "impersonatedUser": None,
                "requestReceivedTimestamp": "2026-01-01T00:00:00.600Z",
                "stageTimestamp": "2026-01-01T00:00:00.700Z",
                "responseApiVersion": "v1",
                "responseKind": "Pod",
                "responseUid": POD_UID,
            },
        },
        "mountedCa": {
            "podUid": POD_UID,
            "path": "/etc/perfeng/postgres-trust/ca.pem",
            "digest": "sha256:" + "d" * 64,
            "observedAt": "2026-01-01T00:00:00.900Z",
            "containerStartedAt": "2026-01-01T00:00:00.925Z",
            "unchangedThrough": "2026-01-01T00:00:03Z",
        },
        "connection": api.connection,
        "authorized": next(iter(api.authorizations), None),
        "execute": next(iter(api.inserts), None),
        "before": {
            "observedAt": "2025-12-31T23:59:58Z",
            "schemaOid": None,
            "xmax": "371",
        },
        "after": {
            "observedAt": "2026-01-01T00:00:05Z",
            "xmax": "412",
            "transaction": {
                "status": "committed",
                "xid": str(api.inserts[0]["txid"]) if api.inserts else None,
            },
        },
        "rows": api.ledger(with_xmin=True),
        **overrides,
    }
    return sign_database_observation(file, preview, result, key)


def sign_database_observation(file, preview, result, key):
    scope = {k: v for k, v in preview.items() if k not in {"requestBody", "admission"}}
    subject = {
        "targetUid": preview["target-uid"],
        "migration": scope,
        "observation": result,
    }
    now = int(datetime.now(UTC).timestamp())
    claims = {
        "sub": scope_uri(subject),
        "iss": scope_uri([preview["target-uid"], "Database"]),
        "aud": "https://github.com/stanimirivanov/perfeng-deploy#verify-stage",
        "iat": now - 1,
        "exp": now + 60,
    }
    token = jwt.encode(
        claims,
        key,
        algorithm="ES256",
        headers={"typ": "perfeng-stage-evidence+jwt"},
    )
    file.write_text(json.dumps({"result": result, "jwt": token}))
    return str(file)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_refuses_submit_without_api_calls(wire, tmp_path):
    api, _, args, _, grant, writer, _ = wire
    fresh, submit = separate_command(
        tmp_path, [*args, "--authorization", str(grant), "--submit", str(writer)]
    )
    api.calls.clear()
    result = run_cli(fresh, submit)
    assert result.returncode == 1 and "migration submission is held" in result.stderr
    assert not api.calls and not api.fence_requests and not api.requests
    assert not api.accepted and api.effects() == 0


def replace_migration_kubeconfig(config, cluster, *, token=None):
    updated = json.loads(config.read_bytes())
    original_ca = Path(updated["clusters"][0]["cluster"]["certificate-authority"])
    original_ca.write_bytes(Path(cluster["certificate-authority"]).read_bytes())
    updated["clusters"][0]["cluster"] = cluster
    if token is not None:
        updated["users"][0]["user"]["token"] = token
    swap = config.with_name("new-kubeconfig")
    swap.write_text(json.dumps(updated))
    swap.replace(config)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("action", ["preview", "recover"])
def test_installed_migration_keeps_checked_target_when_config_changes(
    wire, tmp_path, action
):
    api, cwd, args, preview, grant, writer, key = wire
    command = args
    if action == "recover":
        command = [*args, "--authorization", str(grant)]
        parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
        evidence = database_observation(tmp_path / "readback", preview, api, key)
        command = recovery_command(command, evidence)
    api.calls.clear()
    directory = tmp_path / "replacement"
    directory.mkdir()
    replacement = MigrationAPI(directory, CHECKSUM)
    config = tmp_path / "kubeconfig"
    with serve(directory, replacement) as cluster:
        api.after_get[OWNER_PATH] = lambda: replace_migration_kubeconfig(
            config, cluster
        )
        result = run_cli(cwd, command)
    assert OWNER_PATH not in api.after_get
    assert replacement.calls == []
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    if action == "recover":
        assert attribution_held(result)
        assert api.effects() == 1
    else:
        assert parse_report(result) == preview
        assert not api.requests and not api.fence_requests and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_selects_registered_context(wire, tmp_path):
    api, cwd, args, preview, _, _, _ = wire
    directory = tmp_path / "default"
    directory.mkdir()
    default_api = MigrationAPI(directory, CHECKSUM)
    config = tmp_path / "kubeconfig"
    original = json.loads(config.read_bytes())
    api.calls.clear()
    with serve(directory, default_api) as cluster:
        original["clusters"].append({"name": "default-cluster", "cluster": cluster})
        original["contexts"].append(
            {
                "name": "default-target",
                "context": {"cluster": "default-cluster", "user": "stage-reader"},
            }
        )
        original["current-context"] = "default-target"
        config.write_text(json.dumps(original))
        result = run_cli(cwd, args)
    assert parse_report(result) == preview
    assert ("GET", CLUSTER_PATH) in api.calls
    assert all(method == "GET" for method, _ in api.calls)
    assert default_api.calls == []


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_keeps_reader_snapshot_in_private_tmpdir(
    wire, tmp_path, monkeypatch
):
    api, cwd, args, preview, _, _, _ = wire
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    monkeypatch.setenv("TMPDIR", str(private))
    modes = []
    api.after_get[OWNER_PATH] = lambda: modes.extend(
        S_IMODE(path.stat().st_mode) for path in private.glob("perfeng-migration-*")
    )

    assert parse_report(run_cli(cwd, args)) == preview
    assert modes == [0o600]
    assert list(private.iterdir()) == []


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("empty", [False, True], ids=["missing", "empty"])
def test_installed_migration_refuses_unavailable_tmpdir_before_api(
    wire, tmp_path, monkeypatch, empty
):
    api, cwd, args, _, _, _, _ = wire
    monkeypatch.setenv("TMPDIR", "" if empty else str(tmp_path / "missing"))
    api.calls.clear()

    result = run_cli(cwd, args)
    assert result.returncode == 1 and not result.stdout
    assert api.calls == []


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "credential",
    [
        {"tokenFile": "rotating-token"},
        {
            "exec": {
                "apiVersion": "client.authentication.k8s.io/v1",
                "interactiveMode": "Never",
                "command": "missing-external-credential-helper",
            }
        },
        {"auth-provider": {"name": "external-provider"}},
    ],
    ids=["token-file", "exec", "auth-provider"],
)
def test_installed_migration_refuses_dynamic_reader_before_api(
    wire, tmp_path, credential
):
    api, cwd, args, _, _, _, _ = wire
    config = tmp_path / "kubeconfig"
    updated = json.loads(config.read_bytes())
    updated["users"][0]["user"].update(credential)
    config.write_text(json.dumps(updated))
    api.calls.clear()
    result = run_cli(cwd, args)
    assert result.returncode == 1 and "use a static credential" in result.stderr
    assert api.calls == []


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recorded_migration_post_keeps_verified_binding_after_retarget(wire, tmp_path):
    api, cwd, args, preview, grant, writer, _ = wire
    api.ack = "acknowledged"
    directory = tmp_path / "replacement"
    directory.mkdir()
    replacement = MigrationAPI(directory, CHECKSUM)
    gate = tmp_path / "gate"
    gate.mkdir()
    submit = [*args, "--authorization", str(grant), "--submit", str(writer)]
    with serve(directory, replacement) as cluster, ThreadPoolExecutor() as pool:
        future = pool.submit(run_candidate_cli, cwd, submit, after_writer_review=gate)
        try:
            deadline = monotonic() + 10
            while not (gate / "identity-review-complete").exists():
                assert monotonic() < deadline and not future.done()
                sleep(0.01)
            assert api.writer_calls == [
                ("GET", CLUSTER_PATH),
                ("POST", SELF_REVIEW_PATH),
            ]
            assert not api.fence_requests and not api.requests and api.effects() == 0
            replace_migration_kubeconfig(writer, cluster, token="replacement-token")
        finally:
            (gate / "decision").touch()
        result = parse_report(future.result())
    assert replacement.calls == []
    assert result["submission"] == "acknowledged"
    assert api.writer_calls == [
        ("GET", CLUSTER_PATH),
        ("POST", SELF_REVIEW_PATH),
        ("PUT", FENCE_PATH),
        ("POST", PATH),
    ]
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert api.requests == [
        (PATH, preview["requestBody"].encode("ascii"), "Bearer writer-token")
    ]
    assert api.accepted == [UID] and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "field, diagnostic",
    [
        ("endpoint", "unexpected migration recorder configuration"),
        ("ca", "unexpected migration recorder configuration"),
        ("cluster_uid", "writer cluster differs"),
        ("username", "authenticated migration creator differs"),
        ("uid", "authenticated migration creator differs"),
    ],
)
def test_recorded_migration_refuses_mismatched_writer_binding(
    wire, tmp_path, field, diagnostic
):
    api, cwd, args, _, grant, writer, _ = wire
    directory = tmp_path / "replacement"
    directory.mkdir()
    replacement = MigrationAPI(directory, CHECKSUM)
    with serve(directory, replacement) as cluster:
        if field in {"endpoint", "ca"}:
            config = json.loads(writer.read_bytes())
            key = "server" if field == "endpoint" else "certificate-authority"
            config["clusters"][0]["cluster"][key] = cluster[key]
            writer.write_text(json.dumps(config))
        elif field == "cluster_uid":
            api.writer_cluster_uid = "foreign-cluster"
        else:
            api.writer_identity[field] = "foreign-writer"
        result = run_candidate_cli(
            cwd, [*args, "--authorization", str(grant), "--submit", str(writer)]
        )
    assert result.returncode == 1 and diagnostic in result.stderr
    assert replacement.calls == []
    assert not api.fence_requests and not api.requests and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_lost_create_ack_recovers_original_job_and_sql_effect(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    assert preview["job"] == NAME
    body = preview["requestBody"].encode()
    assert preview["requestDigest"] == "sha256:" + sha256(body).hexdigest()
    enrollment = tmp_path / "migration-destination.json"
    enrolled = json.loads(enrollment.read_bytes())
    canonical = (json.dumps(enrolled, indent=2, sort_keys=True) + "\n").encode()
    enrollment_digest = "sha256:" + sha256(canonical).hexdigest()
    assert preview["destination-enrollment-digest"] == enrollment_digest
    assert (
        json.loads(body)["metadata"]["annotations"][
            "perfeng.io/destination-enrollment-digest"
        ]
        == enrollment_digest
    )
    assert body.endswith(b"\n") and b"\\u00e9" in body and b"<input> &" in body
    result = parse_report(
        run_candidate_cli(
            cwd, [*args, "--authorization", str(grant), "--submit", str(writer)]
        )
    )
    assert result["submission"] == "unacknowledged"
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert api.calls.index(("PUT", FENCE_PATH)) < api.calls.index(("POST", PATH))
    assert api.requests == [(PATH, body, "Bearer writer-token")]
    assert api.accepted == [UID]
    assert api.effects() == 1
    fresh = tmp_path / "fresh-empty-directory"
    fresh.mkdir()
    enrollment.write_bytes(canonical)
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    api.calls.clear()
    recovery = recovery_command([*args, "--authorization", str(grant)], evidence)
    installed = run_cli(fresh, recovery)
    assert attribution_held(installed)
    verified = parse_report(model_recovery(api, preview, recovery, installed))
    assert (verified["jobUid"], verified["state"], verified["ledger"]) == (
        UID,
        "attributed-in-recorder",
        api.ledger(),
    )
    assert len(api.requests) == 1 and len(api.accepted) == 1 and api.effects() == 1
    assert all(method == "GET" for method, _ in api.calls)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recorded_migration_holds_when_job_create_response_uid_differs(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    original = tmp_path / "original-observation"
    database_observation(original, preview, api, key)
    original_result = json.loads(original.read_bytes())["result"]
    assert original_result["jobUid"] == UID

    api.job_create_audit["responseObject"]["metadata"]["uid"] = "different-job-uid"
    changed = tmp_path / "changed-observation"
    evidence = database_observation(changed, preview, api, key)
    assert json.loads(changed.read_bytes())["result"] == {
        **original_result,
        "jobUid": "different-job-uid",
    }

    api.calls.clear()
    recovery = recovery_command(command, evidence)
    refused = model_recovery(api, preview, recovery, run_cli(cwd, recovery))
    assert refused.returncode == 1 and "original Job UID differs" in refused.stderr
    assert not refused.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.accepted == [UID] and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("fault", ["redirect", "retry"])
def test_migration_does_not_follow_redirect_or_resend(wire, fault):
    api, cwd, args, _, grant, writer, _ = wire
    api.ack = fault
    result = parse_report(
        run_candidate_cli(
            cwd, [*args, "--authorization", str(grant), "--submit", str(writer)]
        )
    )
    assert result["submission"] == "unacknowledged"
    assert len(api.requests) == 1 and not api.accepted and api.effects() == 0
    assert not any(path == "/unbound" for _, path in api.calls)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_absent_job_after_lost_create_ack_holds_in_fresh_process(wire, tmp_path):
    api, cwd, args, _, grant, writer, _ = wire
    command = [*args, "--authorization", str(grant)]
    api.ack = "lost-before-accept"
    first = run_candidate_cli(cwd, [*command, "--submit", str(writer)])
    assert parse_report(first)["submission"] == "unacknowledged"
    assert len(api.requests) == 1 and not api.accepted and api.effects() == 0

    fresh, submit = separate_command(tmp_path, [*command, "--submit", str(writer)])
    api.calls.clear()
    result = run_candidate_cli(fresh, submit)
    assert result.returncode == 1 and "hold" in result.stderr
    assert all(method == "GET" for method, _ in api.calls)
    evidence = str(tmp_path / "unavailable-observation")
    # The installed CLI must also hold after the simulated lost Job response.
    api.calls.clear()
    result = run_cli(fresh, submit)
    assert result.returncode == 1 and "migration submission is held" in result.stderr
    assert not api.calls
    result = run_cli(fresh, recovery_command(submit[:-2], evidence))
    assert result.returncode == 1 and "Job is absent" in result.stderr
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert len(api.requests) == 1 and not api.accepted and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "fault", ["lost", "wrong-uid", "wrong-digest", "stale-version"]
)
def test_unverified_fence_response_never_dispatches(wire, tmp_path, fault):
    api, cwd, args, _, grant, writer, _ = wire
    command = [*args, "--authorization", str(grant)]
    submit = [*command, "--submit", str(writer)]
    api.fence_ack = fault
    result = run_candidate_cli(cwd, submit)
    assert result.returncode == 1 and "fence was not acknowledged" in result.stderr

    fresh, replay = separate_command(tmp_path, submit)
    api.calls.clear()
    result = run_candidate_cli(fresh, replay)
    assert (
        result.returncode == 1
        and "fence unavailable, changed or consumed" in result.stderr
    )
    assert all(method == "GET" for method, _ in api.calls)
    evidence = str(tmp_path / "unavailable-observation")
    api.calls.clear()
    result = run_cli(fresh, recovery_command(replay[:-2], evidence))
    assert result.returncode == 1 and "Job is absent" in result.stderr
    assert all(method == "GET" for method, _ in api.calls)
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert not api.requests and not api.accepted and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("stop", [False, True])
def test_fresh_process_holds_while_dispatch_winner_is_paused(wire, tmp_path, stop):
    api, cwd, args, _, grant, writer, _ = wire
    submit = [*args, "--authorization", str(grant), "--submit", str(writer)]
    fresh, replay = separate_command(tmp_path, submit)
    gate = tmp_path / "gate"
    gate.mkdir()
    deadline = monotonic() + 10
    with ThreadPoolExecutor() as pool:
        winner = pool.submit(run_candidate_cli, cwd, submit, before_create=gate)
        try:
            while not (gate / "ready-to-send").exists():
                assert monotonic() < deadline and not winner.done()
                sleep(0.01)
            assert len(api.fence_requests) == len(api.fence_updates) == 1
            assert_stopped_before_create(api, fresh, replay)
        finally:
            if stop:
                (gate / "stop").touch()
            (gate / "decision").touch()
        result = winner.result()
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    if stop:
        assert result.returncode == 75
        assert_stopped_before_create(api, fresh, replay)
    else:
        assert parse_report(result)["state"] == "observe"
        assert len(api.requests) == 1 and api.accepted == [UID] and api.effects() == 1


def assert_stopped_before_create(api, fresh, replay):
    assert not api.requests and not api.accepted and api.effects() == 0
    api.calls.clear()
    result = run_candidate_cli(fresh, replay)
    assert result.returncode == 1 and "fence unavailable" in result.stderr
    assert all(method == "GET" for method, _ in api.calls)
    assert not api.requests and not api.accepted and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_legacy_authorization_only_observes_original_job(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    legacy = json.loads(grant.read_bytes())["items"][:2]
    grant.write_text(json.dumps({"items": legacy}))
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    api.fence = None
    api.calls.clear()
    held = run_cli(cwd, [*command, "--recover", evidence])
    assert attribution_held(held)
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    api.job = None
    api.calls.clear()
    refused = run_cli(cwd, [*command, "--submit", str(writer)])
    assert refused.returncode == 1 and "migration submission is held" in refused.stderr
    assert not api.calls
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert len(api.requests) == 1 and api.accepted == [UID] and api.effects() == 1


def recovery_command(command, evidence):
    path = command.index("--authorization") + 1
    grant = Path(command[path]).with_name("observation-authorization")
    return [*command[:path], str(grant), *command[path + 1 :], "--recover", evidence]


def separate_command(tmp_path, args):
    root = tmp_path / "other-installation"
    root.mkdir()
    for name in (
        "layout",
        "enrollment.json",
        "packages",
        "policy.dsse.json",
        "approval.dsse.json",
        "approval-membership.json",
        "receipt.json",
        "trusted-root.json",
        "cosign-linux-amd64",
        "stage-owner-jwks.json",
        "migration-destination.json",
        "authorization",
        "observation-authorization",
        "writer",
        "kubeconfig",
        "evidence",
    ):
        source, target = tmp_path / name, root / name
        if source.is_dir():
            shutil.copytree(source, target)
        else:
            shutil.copy2(source, target, follow_symlinks=False)
    for name in ("kubeconfig", "writer"):
        path = root / name
        config = json.loads(path.read_bytes())
        cluster = config["clusters"][0]["cluster"]
        copy = root / "trusted-ca.pem"
        shutil.copyfile(cluster["certificate-authority"], copy)
        cluster["certificate-authority"] = str(copy)
        path.write_text(json.dumps(config))
    registration = json.loads((tmp_path / "target.json").read_bytes())
    registration["kubeconfig"] = str(root / "kubeconfig")
    (root / "target.json").write_text(json.dumps(registration))
    command = [
        str(root) + arg[len(str(tmp_path)) :] if arg.startswith(str(tmp_path)) else arg
        for arg in args
    ]
    pwd = root / "empty"
    pwd.mkdir()
    return pwd, command


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("attempt", ["first", "different-name"])
def test_competing_migrations_share_only_the_api(wire, tmp_path, attempt):
    api, cwd, args, _, grant, writer, _ = wire
    primary = [*args, "--authorization", str(grant), "--submit", str(writer)]
    alternate_cwd, alternate = separate_command(tmp_path, primary)
    alternate[alternate.index("--attempt") + 1] = attempt
    if attempt == "first":
        api.readers = Barrier(2)
    with ThreadPoolExecutor() as pool:
        first = pool.submit(run_candidate_cli, cwd, primary)
        second = pool.submit(run_candidate_cli, alternate_cwd, alternate)
        first_result, second_result = first.result(), second.result()
    if attempt == "first":
        winner, loser = sorted(
            (first_result, second_result), key=lambda r: r.returncode
        )
        assert parse_report(winner)["state"] == "observe"
        assert loser.returncode == 1 and "fence was not acknowledged" in loser.stderr
        assert len(api.fence_requests) == 2
    else:
        assert parse_report(first_result)["state"] == "observe"
        assert second_result.returncode == 1, second_result.stderr
        assert "authorization differs" in second_result.stderr
        assert len(api.fence_requests) == 1
    assert len(api.fence_updates) == 1 and len(api.requests) == 1
    assert api.accepted == [UID] and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_ambiguous_migration_readbacks_hold_without_resubmitting(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    original = deepcopy(api.job)
    file = tmp_path / "result"
    command = recovery_command(command, database_observation(file, preview, api, key))
    foreign = deepcopy(original)
    foreign["metadata"]["ownerReferences"] = []
    replaced = stored_job(json.loads(preview["requestBody"]), "replacement")
    for job, diagnostic in (
        (None, "Job is absent"),
        (replaced, "original Job UID"),
        (foreign, "ownership"),
    ):
        api.job = job
        result = run_cli(cwd, command)
        assert result.returncode == 1 and diagnostic in result.stderr
    api.job = deepcopy(original)
    api.job["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] = 31
    assert "API defaults differ" in run_cli(cwd, command).stderr
    api.job = original
    file.unlink()
    assert run_cli(cwd, command).returncode == 1
    wrong = [{**row, "sha256": "0" * 64} for row in api.ledger(with_xmin=True)]
    database_observation(file, preview, api, key, rows=wrong)
    assert "ledger does not match" in run_cli(cwd, command).stderr
    database_observation(file, preview, api, ec.generate_private_key(ec.SECP256R1()))
    assert "signature is invalid or unauthorized" in run_cli(cwd, command).stderr
    assert len(api.requests) == 1 and len(api.accepted) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_holds_signed_ledger_for_other_database(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "database-observation"
    evidence = database_observation(
        file,
        preview,
        api,
        key,
        destination={**DATABASE_DESTINATION, "systemIdentifier": "7590053841817610001"},
    )
    api.calls.clear()
    result = run_cli(cwd, recovery_command(command, evidence))
    assert result.returncode == 1 and "enrolled PostgreSQL destination" in result.stderr
    assert not result.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_holds_replaced_destination_enrollment(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    enrollment = tmp_path / "migration-destination.json"
    replacement = json.loads(enrollment.read_bytes())
    replacement["destination"]["systemIdentifier"] = "7590053841817610001"
    enrollment.write_text(json.dumps(replacement))
    evidence = database_observation(
        tmp_path / "database-observation",
        preview,
        api,
        key,
        destination=replacement["destination"],
    )
    api.calls.clear()
    result = run_cli(cwd, recovery_command(command, evidence))
    assert result.returncode == 1 and "authorization differs" in result.stderr
    assert not result.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recorded_migration_holds_when_original_job_was_a_noop(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    api.other_migrator = True
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    assert api.job["status"]["succeeded"] == 1 and api.effects() == 1
    assert len(api.inserts) == 1
    statement = api.inserts[0]
    assert statement["remote_host"] != api.connection["sourceAddress"]
    assert api.ledger(with_xmin=True)[0]["xmin"] == statement["txid"]
    evidence = database_observation(
        tmp_path / "database-observation",
        preview,
        api,
        key,
        connection=api.connection,
        execute=statement,
    )
    api.calls.clear()
    recovery = recovery_command(command, evidence)
    result = model_recovery(api, preview, recovery, run_cli(cwd, recovery))
    assert result.returncode == 1 and "original Job PostgreSQL session" in result.stderr
    assert not result.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "invalid_audit",
    [
        {
            "username": "system:serviceaccount:perf-platform:rival",
            "creatorUid": "rival",
        },
        {
            "impersonatedUser": {
                "username": "system:serviceaccount:kube-system:job-controller"
            }
        },
        {"responseUid": "pod-with-a-different-uid"},
    ],
    ids=["rival-created-pod", "impersonation", "different-response-uid"],
)
def test_recorded_migration_requires_controller_pod_create_audit(
    wire, tmp_path, invalid_audit
):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "database-observation"
    evidence = database_observation(file, preview, api, key)
    result = json.loads(file.read_bytes())["result"]
    result["pod"]["createAudit"].update(invalid_audit)
    sign_database_observation(file, preview, result, key)
    api.calls.clear()
    recovery = recovery_command(command, evidence)
    refused = model_recovery(api, preview, recovery, run_cli(cwd, recovery))
    assert refused.returncode == 1 and "original Job Pod create audit" in refused.stderr
    assert not refused.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "invalid_ca",
    [
        {"digest": "sha256:" + "e" * 64},
        {"path": "/etc/perfeng/postgres-trust/other.pem"},
        {"observedAt": "2026-01-01T00:00:00.950Z"},
        {"unchangedThrough": "2026-01-01T00:00:01.049Z"},
    ],
    ids=[
        "different-bytes",
        "different-path",
        "after-container-start",
        "gap-before-authorization",
    ],
)
def test_recorded_migration_requires_enrolled_ca_in_original_pod(
    wire, tmp_path, invalid_ca
):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "database-observation"
    evidence = database_observation(file, preview, api, key)
    result = json.loads(file.read_bytes())["result"]
    result["mountedCa"].update(invalid_ca)
    sign_database_observation(file, preview, result, key)
    api.calls.clear()
    recovery = recovery_command(command, evidence)
    refused = model_recovery(api, preview, recovery, run_cli(cwd, recovery))
    assert (
        refused.returncode == 1
        and "original Job mounted PostgreSQL CA" in refused.stderr
    )
    assert not refused.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("event", ["ledger-row", "post-run-snapshot"])
def test_recorded_migration_requires_database_event_order(wire, tmp_path, event):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "database-observation"
    evidence = database_observation(file, preview, api, key)
    result = json.loads(file.read_bytes())["result"]
    if event == "ledger-row":
        result["rows"][0]["applied_at"] = "2026-01-01T00:00:01.049999Z"
        diagnostic = "migration ledger differs"
    else:
        result["after"]["observedAt"] = "2026-01-01T00:00:02.000900Z"
        diagnostic = "post-run database observation predates completed ledger INSERT"
    sign_database_observation(file, preview, result, key)
    api.calls.clear()
    recovery = recovery_command(command, evidence)
    refused = model_recovery(api, preview, recovery, run_cli(cwd, recovery))
    assert refused.returncode == 1 and diagnostic in refused.stderr
    assert not refused.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recorded_migration_requires_original_attempt_and_row_transaction(
    wire, tmp_path
):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    file = tmp_path / "database-observation"
    evidence = database_observation(file, preview, api, key)
    result = json.loads(file.read_bytes())["result"]
    cases = (
        (
            {"audit": {**result["audit"], "attempt": "second"}},
            "original Job audit",
        ),
        (
            {"rows": [{**row, "xmin": row["xmin"] + 1} for row in result["rows"]]},
            "different PostgreSQL transaction",
        ),
        (
            {
                "after": {
                    **result["after"],
                    "transaction": {**result["after"]["transaction"], "status": None},
                }
            },
            "no proven commit",
        ),
        (
            {
                "rows": [
                    {**row, "applied_at": "2026-01-01T00:00:03Z"}
                    for row in result["rows"]
                ]
            },
            "migration ledger differs",
        ),
    )
    api.calls.clear()
    recovery = recovery_command(command, evidence)
    for changed, diagnostic in cases:
        sign_database_observation(file, preview, {**result, **changed}, key)
        refused = model_recovery(api, preview, recovery, run_cli(cwd, recovery))
        assert refused.returncode == 1 and diagnostic in refused.stderr
        assert not refused.stdout
    sign_database_observation(
        file,
        preview,
        {
            "jobUid": UID,
            "database": "perfeng",
            "schema": "perfeng_control",
            "tlsVerified": True,
            "emptyBeforeCreate": True,
            "rows": api.ledger(),
        },
        key,
    )
    legacy = run_cli(cwd, recovery)
    assert legacy.returncode == 1 and "evidence version 2" in legacy.stderr
    assert not legacy.stdout
    sign_database_observation(file, preview, result, key)
    (tmp_path / "migration-destination.json").unlink()
    unenrolled = run_cli(cwd, recovery)
    assert unenrolled.returncode == 1
    assert "enrolled PostgreSQL destination unavailable" in unenrolled.stderr
    assert not unenrolled.stdout
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    assert len(api.requests) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_invalid_release_target_authority_and_stage_cannot_create(wire, tmp_path):
    api, cwd, args, _, grant, writer, _ = wire
    command = [*args, "--authorization", str(grant), "--submit", str(writer)]
    invalid_release = command.copy()
    invalid_release[2] = "sha256:" + "f" * 64
    assert run_candidate_cli(cwd, invalid_release).returncode == 1

    changed = json.loads(grant.read_bytes())
    changed["items"][0]["metadata"]["annotations"]["perfeng.io/request-digest"] = (
        "sha256:" + "f" * 64
    )
    different_grant = tmp_path / "different-grant"
    different_grant.write_text(json.dumps(changed))
    invalid_authority = command.copy()
    invalid_authority[invalid_authority.index("--authorization") + 1] = str(
        different_grant
    )
    assert "authorization differs" in run_candidate_cli(cwd, invalid_authority).stderr

    api.stage.cluster_uid = "foreign-cluster"
    assert "cluster differs" in run_candidate_cli(cwd, command).stderr
    api.stage.cluster_uid = "registered"
    api.stage.versions["perfeng-control-plane-database"] = "10"
    assert "preparation stage inputs blocked" in run_candidate_cli(cwd, command).stderr
    assert not api.fence_requests and not api.fence_updates
    assert not api.requests and not api.accepted and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_missing_replaced_or_changed_fence_refuses_before_writing(wire):
    api, cwd, args, _, grant, writer, _ = wire
    command = [*args, "--authorization", str(grant), "--submit", str(writer)]
    original = deepcopy(api.fence)
    api.fence = None
    assert "fence unavailable" in run_candidate_cli(cwd, command).stderr
    for fields in (
        {"uid": "replacement", "resourceVersion": "60"},
        {"resourceVersion": "61"},
    ):
        api.fence = deepcopy(original)
        api.fence["metadata"].update(fields)
        assert "fence unavailable" in run_candidate_cli(cwd, command).stderr
    api.fence = original
    api.fence["data"] = {"request-digest": "wrong"}
    assert "fence unavailable" in run_candidate_cli(cwd, command).stderr
    assert not api.fence_requests and not api.fence_updates
    assert not api.requests and not api.accepted and api.effects() == 0


def without_migration():
    return migration_release(include_member=False)


def mismatched_migration():
    return migration_release(image=IMAGE[:-1] + "b")


@pytest.mark.parametrize(
    "checkout, diagnostic",
    [
        (without_migration, "exactly one retained migration"),
        (mismatched_migration, "differs from the selected Control Plane"),
    ],
    indirect=["checkout"],
)
def test_invalid_retained_migration_stops_before_api(
    checkout, monkeypatch, tmp_path, capsys, diagnostic
):
    destination = Destination()
    recording_processes(monkeypatch, destination)
    target = kubeconfig(
        tmp_path,
        {
            "server": "https://unused.invalid",
            "certificate-authority-data": "test-ca",
        },
    )
    command = [
        "migration",
        *checkout,
        "--registration",
        target,
        "--evidence",
        str(tmp_path),
        "--attempt",
        "first",
        "--writer-uid",
        "writer-uid",
        "--ledger-digest",
        "sha256:" + "a" * 64,
    ]
    assert main(command) == 1
    assert diagnostic in capsys.readouterr().err
    assert not destination.calls


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_native_audit_defaults_and_unset_template_timestamp(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
    del api.job["spec"]["template"]["metadata"]["creationTimestamp"]
    original = api.job_create_audit
    original["requestURI"] += "?timeout=20s"
    evidence = database_observation(tmp_path / "readback", preview, api, key)
    assert attribution_held(run_cli(cwd, recovery_command(command, evidence)))

    for query in ("?dryRun=All", "?timeout=20s&dryRun=All"):
        event = {**original, "requestURI": PATH + query}
        with pytest.raises(AttributionRefused):
            job_audit_observation(event, preview)
    changed = deepcopy(original)
    changed["requestObject"]["spec"]["parallelism"] = 2
    with pytest.raises(AttributionRefused):
        job_audit_observation(changed, preview)
