"""Preparation clients use only the password sources qualified for their driver."""

from pathlib import Path

import pytest
import yaml

DIRECT = ("schema-qualification", "runtime-grants")
ROOT = Path(__file__).parents[2]


@pytest.mark.parametrize("step", DIRECT)
def test_password_projection(step):
    job = yaml.safe_load((ROOT / f"release/preparation/{step}.yaml").read_text())
    pod = job["spec"]["template"]["spec"]
    assert (
        pod["securityContext"]["runAsUser"] == pod["securityContext"]["fsGroup"] == 999
    )
    (client,) = pod["containers"]
    assert client["securityContext"]["readOnlyRootFilesystem"]
    env = {item["name"]: item.get("value") for item in client["env"]}
    assert "PGPASSWORD" not in env
    assert env["PGPASSFILE"] == "/run/pgpass/login"
    assert env["PGSSLMODE"] == "verify-full"
    assert env["PGREQUIREAUTH"] == "scram-sha-256"
    mounts = {v["name"]: v for v in client["volumeMounts"]}
    volumes = {v["name"]: v for v in pod["volumes"]}
    assert mounts["login"]["mountPath"] == "/run/login"
    assert mounts["login"]["readOnly"]
    assert volumes["login"]["secret"] == {
        "secretName": "perfeng-control-plane-database",
        "defaultMode": 0o440,
        "items": [{"key": "migration-password", "path": "password"}],
    }
    assert mounts["pgpass"]["mountPath"] == "/run/pgpass"
    assert volumes["pgpass"]["emptyDir"]["medium"] == "Memory"
