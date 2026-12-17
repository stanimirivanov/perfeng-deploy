"""Verify the installed Database path on opt-in disposable Kubernetes."""

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from activation.stage import enroll_keys, install_claim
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

pytestmark = pytest.mark.integration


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
    writer, observer = lab_identities(target, tmp_path)
    initial_writes = check_isolation(postgres_lab, writer)
    env = owner_environment(tmp_path, writer)
    enroll, cmd = stage_command(tmp_path, observer, tools.cosign)
    rows = read_rows(tmp_path, cmd)
    assert all(
        "required object absent" in rows[n]["remediation"] for n in (TLS, AUTH, STORAGE)
    )
    key = ec.generate_private_key(ec.SECP256R1())
    reject_wrong_certificate(env)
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


def reject_wrong_certificate(env):
    cert = Path(env["DB_CERT"])
    original = cert.read_bytes()
    cert.write_bytes(Path(env["DB_CA"]).read_bytes())
    assert owner_create(env, 0).returncode
    cert.write_bytes(original)


def check_isolation(lab, writer):
    target, tools = lab
    assert writes(target, tools) == []
    denied = writer.run(
        "-n",
        "perf-platform",
        "create",
        "--dry-run=server",
        "-f",
        "-",
        data=json.dumps(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": STORAGE},
                "type": "Opaque",
                "immutable": True,
                "data": {"s3.json": "e30="},
            }
        ).encode(),
        check=False,
    )
    assert denied.returncode and b"database-foundation-inputs" in denied.stderr
    observed = writes(target, tools)
    assert len(observed) == 1 and observed[0][::2] == ("create", 403)
    return observed
