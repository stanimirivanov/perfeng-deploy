"""Retained migration conftest checks."""

import json
import shutil
from hashlib import sha256
from pathlib import Path

import pytest
from activation.stage import checkout as checkout
from activation.stage import (
    kubeconfig,
)
from migration_wire import (
    MigrationAPI,
    serve,
)

from .client import (
    CHECKSUM,
    LEDGER,
    approved_stage,
    parse_report,
    run_cli,
    writer_config,
)
from .release import DATABASE_DESTINATION, JOB_CONTROLLER_UID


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
