"""Simulated login checks against a private copy of the retained roles Job."""

from base64 import b64encode
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from installer.deliveries import verify_login
from installer.owners import CA, DATABASE


@pytest.fixture
def login(tmp_path):
    job = yaml.safe_load(Path("release/preparation/database-roles.yaml").read_text())
    root = tmp_path / "ca"
    root.write_text("test-ca")
    passwords = tmp_path / "pass"
    passwords.write_text(
        "db:15432:perfeng:postgres:admin\n"
        "db:15432:perfeng:perfeng_migration:first\n"
        "db:15432:perfeng:perfeng_runtime:second\n"
    )
    objects = {
        DATABASE: {
            "data": {
                "migration-password": b64encode(b"first"),
                "runtime-password": b64encode(b"second"),
            }
        },
        CA: {"data": {"ca.pem": "test-ca"}},
    }
    wire = SimpleNamespace(
        jobs={"roles": job},
        secrets={"perfeng-postgres-auth": {"data": {"password": b64encode(b"admin")}}},
        resources=SimpleNamespace(objects=objects),
        role_logins=[],
    )
    env = dict(
        PGHOST="db",
        PGPORT="15432",
        PGDATABASE="perfeng",
        PGPASSFILE=passwords,
        PGSSLROOTCERT=root,
    )
    return wire, env, job["spec"]["template"]["spec"]["containers"][0]["env"]


@pytest.mark.parametrize(
    "variable", ["MIGRATION_PASSWORD", "RUNTIME_PASSWORD", "PGPASSWORD"]
)
@pytest.mark.parametrize("fault", ["missing", "duplicate", "other_secret", "other_key"])
def test_binding_required(login, variable, fault):
    wire, env, variables = login
    item = next(v for v in variables if v["name"] == variable)
    if fault == "missing":
        variables.remove(item)
    elif fault == "duplicate":
        variables.append(item)
    elif fault == "other_secret":
        item["valueFrom"]["secretKeyRef"]["name"] = "other"
    else:
        item["valueFrom"]["secretKeyRef"]["key"] = "other"
    assert not verify_login(wire, dict(env, PGUSER="perfeng_migration"))
    assert not wire.role_logins


def test_distinct_login_evidence(login):
    wire, env, variables = login
    variables.reverse()
    assert verify_login(wire, dict(env, PGUSER="postgres"))
    assert verify_login(wire, dict(env, PGUSER="perfeng_migration"))
    assert not verify_login(wire, dict(env, PGUSER="perfeng_migration"))
    runtime = dict(env, PGUSER="perfeng_runtime")
    assert not verify_login(wire, dict(env, PGUSER="other"))
    passwords = env["PGPASSFILE"]
    original = passwords.read_text()
    passwords.write_text(original.replace("second", "first"))
    assert not verify_login(wire, runtime)
    passwords.write_text(original)
    assert verify_login(wire, runtime)
    assert wire.role_logins == ["perfeng_migration", "perfeng_runtime"]
