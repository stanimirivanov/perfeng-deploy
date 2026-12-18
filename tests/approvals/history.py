"""Shared signed Operations policy and private local approval history."""

import base64
import json
import subprocess
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from checkout_fixtures import signed

PACKAGE = "ghcr.io/tenant/releases"
D = "sha256:" + "1" * 64
B = "sha256:" + "2" * 64
NOW = datetime(2026, 12, 1, 12, tzinfo=UTC)
APPROVAL = "application/vnd.perfeng.approval.v1+json"
POLICY = "application/vnd.perfeng.policy.v1+json"


@pytest.fixture
def enrolled(tmp_path):
    key = Ed25519PrivateKey.generate()
    (tmp_path / "enrollment.json").write_text(
        json.dumps(
            {
                "project": "perfeng",
                "package": PACKAGE,
                "minimumVersion": 3,
                "operationsKey": base64.b64encode(
                    key.public_key().public_bytes_raw()
                ).decode(),
            }
        )
    )
    repo = tmp_path / "approvals"
    repo.mkdir()

    def git(*args):
        return (
            subprocess.check_output(
                [
                    "git",
                    "-c",
                    "user.name=Operations",
                    "-c",
                    "user.email=ops@example.invalid",
                    *args,
                ],
                cwd=repo,
            )
            .decode()
            .strip()
        )

    git("init", "--quiet")
    path = repo / "projects/perfeng/approvals/sha256" / (D[7:] + ".dsse.json")
    path.parent.mkdir(parents=True)
    approval = dict(
        project="perfeng",
        descriptor=f"{PACKAGE}@{D}",
        bundle=f"{PACKAGE}@{B}",
        approvedAt="2026-11-30T00:00:00Z",
    )

    def commit(record):
        path.write_bytes(record)
        git("add", ".")
        git("commit", "-qm", "approval")
        return git("rev-parse", "HEAD")

    policy = dict(
        project="perfeng",
        version=3,
        issuedAt="2026-12-01T00:00:00Z",
        expiresAt="2026-12-03T00:00:00Z",
        approvalCommit=commit(signed(key, APPROVAL, approval)),
        issuer="https://token.actions.githubusercontent.com",
        signer="https://github.com/tenant/project/.github/workflows/publish.yml@refs/heads/main",
        trustedRootDigest=B,
        deniedReleases=[],
        deniedSigners=[],
    )

    def save():
        (tmp_path / "policy.dsse.json").write_bytes(signed(key, POLICY, policy))

    save()
    return tmp_path, key, policy, approval, commit, save
