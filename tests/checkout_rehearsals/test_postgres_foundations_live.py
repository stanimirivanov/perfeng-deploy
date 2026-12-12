"""Run the Database first-create instructions against disposable Kubernetes."""

from base64 import b64decode, b64encode
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import secrets
import subprocess

from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from checkout_fixtures import REPO
from test_stage_verifier import enroll_keys, install_claim
from .support import HandoffCLI
from .sync_inputs import disposable_approval
from .test_root_sync_live import events

pytestmark = pytest.mark.integration
HOST = "postgres.perf-platform.svc.cluster.local"
TLS = "perfeng-checkout-439-postgres-server-tls"
AUTH = "perfeng-postgres-auth"
STORAGE = "perfeng-s3-server-auth-v3"


def lab_identities(target, tmp):
    """Provision separate test-only credentials in the lab's vacant namespace."""
    ns = "perf-platform"
    target.run("create", "namespace", ns)

    def grant(role, actor, *rules, cluster=False):
        scope = [] if cluster else ["-n", ns]
        kind = "clusterrole" if cluster else "role"
        target.run(*scope, "create", kind, role, *rules)
        target.run(
            *scope,
            "create",
            kind + "binding",
            role,
            f"--{kind}={role}",
            f"--serviceaccount={ns}:{actor}",
        )

    def account(actor):
        target.run("-n", ns, "create", "serviceaccount", actor)
        return replace(
            target,
            kubeconfig=target.actor_config(tmp, actor, duration="10m", namespace=ns),
        )

    writer = account("db-writer")
    observer = account("stage-observer")
    grant("lab-first-create", "db-writer", "--verb=create", "--resource=secrets")
    names = [f"--resource-name={name}" for name in (TLS, AUTH)]
    grant("lab-private-read", "db-writer", "--verb=get", "--resource=secrets", *names)
    grant(
        "lab-stage-get",
        "stage-observer",
        "--verb=get",
        "--resource=secrets",
        *names,
        f"--resource-name={STORAGE}",
    )
    grant(
        "lab-identity",
        "stage-observer",
        "--verb=get",
        "--resource=namespaces",
        "--resource-name=kube-system",
        cluster=True,
    )
    return writer, observer


def owner_environment(tmp, target):
    """Create synthetic owner inputs confined to the private fixture directory."""
    env = {
        "DB_HOST": HOST,
        "DB_CONTEXT": target.context,
        "DB_NAMESPACE": "perf-platform",
        "DB_KUBECONFIG": str(target.kubeconfig),
        "DB_CA": str(tmp / "ca.crt"),
        "DB_KEY": str(tmp / "tls.key"),
        "DB_CERT": str(tmp / "tls.crt"),
        "DB_PASSWORD_FILE": str(tmp / "password"),
        "TLS_SECRET": TLS,
        "AUTH_SECRET": AUTH,
        "TLS_RECEIPT": str(tmp / "tls.receipt"),
        "AUTH_RECEIPT": str(tmp / "auth.receipt"),
    }

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=tmp, check=True, capture_output=True)

    openssl(
        "req",
        "-new",
        "-x509",
        "-nodes",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-subj",
        "/CN=Disposable CA",
        "-keyout",
        "ca.key",
        "-out",
        "ca.crt",
        "-days",
        "1",
    )
    openssl(
        "req",
        "-new",
        "-nodes",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-subj",
        "/CN=postgres",
        "-keyout",
        "tls.key",
        "-out",
        "tls.csr",
    )
    (tmp / "extensions").write_text(
        f"subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n"
    )
    openssl(
        "x509",
        "-req",
        "-in",
        "tls.csr",
        "-CA",
        "ca.crt",
        "-CAkey",
        "ca.key",
        "-days",
        "1",
        "-extfile",
        "extensions",
        "-out",
        "tls.crt",
    )
    (tmp / "password").write_text(secrets.token_urlsafe(32))
    return env


def owner_create(env, index):
    # Execute the shipped Bash blocks so the qualification fails on runbook drift.
    guide = (REPO / "docs/installer-procedure.md").read_text()
    section = guide.split("### Deliver the two PostgreSQL foundation Secrets\n")[1]
    setup, tls, auth = re.findall(r"```bash\n(.*?)```", section.split("\n## ")[0], re.S)
    return subprocess.run(
        ["bash", "-c", setup + (tls, auth)[index]],
        env={**os.environ, **env},
        capture_output=True,
        timeout=30,
    )


def stage_command(tmp, target, tool):
    local, enroll, digest, _, _ = disposable_approval(
        tmp,
        Path(os.environ["PERFENG_ROOT_SYNC_RELEASE"]),
        Path(os.environ["PERFENG_ROOT_SYNC_TRUSTED_ROOT"]),
        tool,
    )
    reg = tmp / "registration.json"
    reg.write_text(
        json.dumps(
            dict(
                schemaVersion=1,
                kubeconfig=str(target.kubeconfig),
                context=target.context,
                kubeSystemUid=target.cluster_uid(),
            )
        )
    )
    (tmp / "evidence").mkdir()
    return enroll, [
        "verify-stage",
        local,
        digest,
        "--registration",
        reg,
        "--checkout-enrollment",
        enroll,
        "--stage",
        "foundations",
        "--evidence",
        tmp / "evidence",
    ]


def read_rows(tmp, command):
    proc = HandoffCLI().run(*command, cwd=tmp)
    assert proc.returncode == 1, "the unrehearsed Storage input must still block"
    doc = json.loads(proc.stdout)
    assert not doc["eligible"]
    for private_file in ("password", "tls.key"):
        value = (tmp / private_file).read_bytes()
        if any(v in proc.stdout + proc.stderr for v in (value, b64encode(value))):
            pytest.fail("private input appeared in verifier output", pytrace=False)
    return {
        r["requirement"]["name"]: r
        for r in doc["rows"]
        if r["requirement"]["stage"] == "foundations"
    }


def owner_checks(target, row, env, receipt, files):
    name = row["requirement"]["name"]
    assert row["requirement"]["role"] == "Database"
    obj = target.obj("-n", "perf-platform", "get", "secret", name)
    uid, rv = Path(receipt).read_text().split()
    identity = row["evidenceScope"]["object"]
    assert (uid, rv) == (identity["uid"], identity["resourceVersion"])
    assert (uid, rv) == (obj["metadata"]["uid"], obj["metadata"]["resourceVersion"])
    assert obj["immutable"]
    if set(obj["data"]) != set(files):
        pytest.fail("unexpected Secret key coverage", pytrace=False)
    for k, path in files.items():
        if b64decode(obj["data"][k]) != Path(env[path]).read_bytes():
            pytest.fail("private owner input mismatch", pytrace=False)


def writes(target, tools):
    return [
        (e["verb"], e["objectRef"].get("name"), e["responseStatus"]["code"])
        for e in events(target, tools)
        if e["stage"] == "ResponseComplete"
        and e.get("objectRef", {}).get("resource") == "secrets"
        and e["objectRef"].get("namespace") == "perf-platform"
        and e["verb"] in {"create", "patch", "update", "delete", "deletecollection"}
    ]


def verify_retry(tmp, cmd, env):
    assert owner_create(env, 0).returncode
    assert owner_create(env, 1).returncode
    first = read_rows(tmp, cmd)
    second = read_rows(tmp, cmd)
    assert all(
        first[n] == second[n] and second[n]["status"] == "verified" for n in (TLS, AUTH)
    )
    assert second[STORAGE]["status"] == "blocked"


def test_postgres_foundation_owner_delivery_and_resume(postgres_lab, tmp_path):
    target, tools = postgres_lab
    initial_writes = writes(target, tools)
    writer, observer = lab_identities(target, tmp_path)
    env = owner_environment(tmp_path, writer)
    enroll, cmd = stage_command(tmp_path, observer, tools.cosign)
    rows = read_rows(tmp_path, cmd)
    assert all(
        "required object absent" in rows[n]["remediation"] for n in (TLS, AUTH, STORAGE)
    )
    key = ec.generate_private_key(ec.SECP256R1())
    assert owner_create({**env, "DB_HOST": "wrong.invalid"}, 0).returncode
    assert writes(target, tools) == initial_writes
    assert owner_create(env, 0).returncode == 0
    rows = read_rows(tmp_path, cmd)
    assert rows[TLS]["status"] == rows[AUTH]["status"] == "blocked"
    owner_checks(
        writer,
        rows[TLS],
        env,
        env["TLS_RECEIPT"],
        {"tls.crt": "DB_CERT", "tls.key": "DB_KEY"},
    )
    enroll_keys(enroll, [(rows[TLS], key)])
    install_claim(tmp_path, rows[TLS], key)
    rows = read_rows(tmp_path, cmd)
    assert rows[TLS]["status"] == "verified" and rows[AUTH]["status"] == "blocked"
    assert owner_create(env, 1).returncode == 0
    rows = read_rows(tmp_path, cmd)
    owner_checks(
        writer, rows[AUTH], env, env["AUTH_RECEIPT"], {"password": "DB_PASSWORD_FILE"}
    )
    install_claim(tmp_path, rows[AUTH], ec.generate_private_key(ec.SECP256R1()))
    assert read_rows(tmp_path, cmd)[AUTH]["status"] == "blocked"
    install_claim(tmp_path, rows[AUTH], key)
    verify_retry(tmp_path, cmd, env)
    assert writes(target, tools) == initial_writes + [
        ("create", TLS, 201),
        ("create", AUTH, 201),
    ]
    target.run("-n", "perf-platform", "annotate", "secret", AUTH, "fixture=changed")
    changed = read_rows(tmp_path, cmd)
    assert changed[AUTH]["status"] == "blocked" and changed[TLS]["status"] == "verified"
