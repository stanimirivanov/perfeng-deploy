"""Qualify the maintained migration entry point against a recording target."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from threading import Barrier

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

import pytest
import yaml

from handoff.cli import main
from handoff.models import Record
from test_stage_verifier import checkout as checkout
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
from migration_wire import (
    MigrationAPI,
    NAME,
    PATH,
    SQL,
    UID,
    VERSION,
    serve,
    stored_job,
)


IMAGE = "ghcr.io/stanimirivanov/perfeng-control-plane@sha256:" + "c" * 64
REVISION = "a" * 40
MIGRATION = "perfeng-checkout-439-migration"
NAMESPACE = "perf-platform"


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

from handoff.cli import main

enrollment = Path(sys.argv[sys.argv.index("--checkout-enrollment") + 1])
files = resources.files
resources.files = lambda module: (
    enrollment / "packages" if module == "handoff.registry" else files(module)
)
run = subprocess.run
def observe(args, **kw):
    if args[0] == os.environ["PERFENG_TEST_COSIGN"]:
        assert args[1:3] == ["verify-blob-attestation", "--offline"]
        return subprocess.CompletedProcess(args, 0)
    return run(args, **kw)
subprocess.run = observe
raise SystemExit(main(sys.argv[1:]))
"""

CHECKSUM = sha256(SQL.encode()).hexdigest()
LEDGER = [{"version": VERSION, "sha256": CHECKSUM}]


def run_cli(directory, command):
    assert not list(directory.iterdir())
    return subprocess.run(
        [sys.executable, "-c", START_CLI, *command],
        capture_output=True,
        text=True,
        cwd=directory,
        env={
            key: os.environ[key]
            for key in (
                "PATH",
                "PERFENG_TEST_COSIGN",
                "PYTHONPATH",
                "COVERAGE_PROCESS_CONFIG",
                "COVERAGE_FILE",
            )
            if key in os.environ
        },
        timeout=30,
        check=False,
    )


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
def wire(tmp_path, checkout):
    if not shutil.which("kubectl"):
        pytest.skip("pinned kubectl required")
    api = MigrationAPI(tmp_path, CHECKSUM)
    cwd = tmp_path / "empty"
    cwd.mkdir()
    with serve(tmp_path, api) as cluster:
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
        preview = parse_report(run_cli(cwd, args))
        assert not api.requests and not api.accepted and api.effects() == 0
        assert all(method == "GET" for method, _ in api.calls)
        grant = tmp_path / "authorization"
        grant.write_text(json.dumps(api.install(preview)))
        writer = writer_config(target)
        yield api, cwd, args, preview, grant, writer, key


def database_observation(file, preview, audit_uid, rows, key, **overrides):
    scope = {k: v for k, v in preview.items() if k not in {"requestBody", "admission"}}
    result = {
        "jobUid": audit_uid,
        "database": "perfeng",
        "schema": "perfeng_control",
        "tlsVerified": True,
        "emptyBeforeCreate": True,
        "rows": rows,
        **overrides,
    }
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
def test_lost_create_ack_recovers_original_job_and_sql_effect(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    assert preview["job"] == NAME
    body = preview["requestBody"].encode()
    assert preview["requestDigest"] == "sha256:" + sha256(body).hexdigest()
    assert body.endswith(b"\n") and b"\\u00e9" in body and b"<input> &" in body
    result = parse_report(
        run_cli(cwd, [*args, "--authorization", str(grant), "--submit", str(writer)])
    )
    assert result["submission"] == "unacknowledged"
    assert api.requests == [(PATH, body, "Bearer writer-token")]
    assert api.accepted == [UID]
    assert api.effects() == 1
    cwd.rmdir()
    fresh = tmp_path / "fresh-empty-directory"
    fresh.mkdir()
    evidence = database_observation(
        tmp_path / "readback", preview, api.accepted[0], api.ledger(), key
    )
    api.calls.clear()
    verified = parse_report(
        run_cli(fresh, [*args, "--authorization", str(grant), "--recover", evidence])
    )
    assert (verified["jobUid"], verified["state"], verified["ledger"]) == (
        UID,
        "verified",
        api.ledger(),
    )
    assert len(api.requests) == 1 and len(api.accepted) == 1 and api.effects() == 1
    assert all(method == "GET" for method, _ in api.calls)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("fault", ["redirect", "retry"])
def test_migration_does_not_follow_redirect_or_resend(wire, fault):
    api, cwd, args, _, grant, writer, _ = wire
    api.ack = fault
    result = parse_report(
        run_cli(cwd, [*args, "--authorization", str(grant), "--submit", str(writer)])
    )
    assert result["submission"] == "unacknowledged"
    assert len(api.requests) == 1 and not api.accepted and api.effects() == 0
    assert not any(path == "/unbound" for _, path in api.calls)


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
        "authorization",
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
        first = pool.submit(run_cli, cwd, primary)
        second = pool.submit(run_cli, alternate_cwd, alternate)
        assert parse_report(first.result())["state"] == "observe"
        result = second.result()
    if attempt == "first":
        assert parse_report(result)["state"] == "observe"
        assert len(api.requests) == 2
    else:
        assert result.returncode == 1, result.stderr
        assert "authorization differs" in result.stderr
        assert len(api.requests) == 1
    assert api.accepted == [UID] and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_ambiguous_migration_readbacks_hold_without_resubmitting(wire, tmp_path):
    api, cwd, args, preview, grant, writer, key = wire
    command = [*args, "--authorization", str(grant)]
    parse_report(run_cli(cwd, [*command, "--submit", str(writer)]))
    original = deepcopy(api.job)
    file = tmp_path / "result"
    command += [
        "--recover",
        database_observation(file, preview, UID, api.ledger(), key),
    ]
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
    wrong = [{**row, "sha256": "0" * 64} for row in api.ledger()]
    database_observation(file, preview, UID, wrong, key)
    assert "ledger does not match" in run_cli(cwd, command).stderr
    database_observation(
        file, preview, UID, api.ledger(), ec.generate_private_key(ec.SECP256R1())
    )
    assert "signature is invalid or unauthorized" in run_cli(cwd, command).stderr
    assert len(api.requests) == 1 and len(api.accepted) == 1 and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_invalid_release_target_authority_and_stage_cannot_create(wire, tmp_path):
    api, cwd, args, _, grant, writer, _ = wire
    command = [*args, "--authorization", str(grant), "--submit", str(writer)]
    invalid_release = command.copy()
    invalid_release[2] = "sha256:" + "f" * 64
    assert run_cli(cwd, invalid_release).returncode == 1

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
    assert "authorization differs" in run_cli(cwd, invalid_authority).stderr

    api.stage.cluster_uid = "foreign-cluster"
    assert "cluster differs" in run_cli(cwd, command).stderr
    api.stage.cluster_uid = "registered"
    api.stage.versions["perfeng-control-plane-database"] = "10"
    assert "preparation stage inputs blocked" in run_cli(cwd, command).stderr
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
        "--submit",
        str(tmp_path / "writer"),
        "--authorization",
        str(tmp_path / "grant"),
    ]
    assert main(command) == 1
    assert diagnostic in capsys.readouterr().err
    assert not destination.calls
