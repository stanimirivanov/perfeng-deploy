"""Drive the laptop verifier with equivalent encrypted releases and changed evidence."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from handoff import Refused
from checkout_fixtures import graph
from handoff.delivery import verify_handoff


@pytest.mark.integration
@pytest.mark.parametrize(
    "failure,reason",
    [
        ("truncated", "decryption failed"),
        ("substitute", "missing"),
        ("corrupt", "corrupt handoff"),
        ("missing", "missing"),
        ("extra", "extra handoff"),
        ("subject", "wrong provenance subject"),
        ("materials", "wrong builder or release materials"),
        ("binary", "Cosign checksum mismatch"),
    ],
)
def test_verify_rejects_bad_encrypted_evidence(tmp_path, failure, reason):
    if not shutil.which("age-keygen") or not shutil.which("age"):
        pytest.skip("local age tools unavailable")
    d, raw = graph(tmp_path, failure)
    identity = tmp_path / "identity"
    subprocess.run(
        ["age-keygen", "-o", str(identity)], check=True, stderr=subprocess.DEVNULL
    )
    recipient = subprocess.check_output(
        ["age-keygen", "-y", str(identity)], text=True
    ).strip()
    ciphertext = tmp_path / "received.age"
    encrypted = subprocess.check_output(["age", "-r", recipient], input=raw)
    ciphertext.write_bytes(encrypted[:-100] if failure == "truncated" else encrypted)
    with pytest.raises((Refused, ValueError), match=reason):
        verify_handoff(tmp_path, d, ciphertext, identity)


def test_workflow_only_uploads_successful_recipient_pinned_stream():

    job = yaml.safe_load(
        (
            Path(__file__).resolve().parents[1] / ".github/workflows/acquire.yml"
        ).read_text()
    )["jobs"]["acquire"]
    assert job["permissions"] == {"contents": "read", "packages": "read"}
    assert "github.ref_protected" in job["if"]
    stream = next(s for s in job["steps"] if s.get("name") == "Acquire and encrypt")
    assert stream["env"]["RECIPIENT"] == "${{ vars.GHCR_HANDOFF_AGE_RECIPIENT }}"
    assert "set -euo pipefail" in stream["run"]
    assert "env -u GH_TOKEN" in stream["run"]
    upload = next(s for s in job["steps"] if "upload-artifact" in s.get("uses", ""))
    assert upload["if"] == "success()"
    assert upload["with"]["path"] == "${{ runner.temp }}/encrypted-handoff/handoff.age"


@pytest.mark.integration
@pytest.mark.parametrize("kind", ["real", "forged"])
def test_verify_real_synthetic_fulcio_and_rekor_evidence(
    tmp_path, kind, archived_package_enrollment
):
    cosign = os.environ.get("PERFENG_TEST_COSIGN")
    if not cosign or not shutil.which("age-keygen") or not shutil.which("age"):
        pytest.skip("pinned Cosign and system age required")
    d, raw = graph(tmp_path, kind)
    (tmp_path / "cosign-linux-amd64").unlink()
    (tmp_path / "cosign-linux-amd64").symlink_to(Path(cosign).resolve())
    key = tmp_path / "local-identity"
    subprocess.run(
        ["age-keygen", "-o", str(key)], stderr=subprocess.DEVNULL, check=True
    )
    recipient = subprocess.check_output(
        ["age-keygen", "-y", str(key)], text=True
    ).strip()
    cipher = tmp_path / "retained.age"
    cipher.write_bytes(subprocess.check_output(["age", "-r", recipient], input=raw))
    if kind == "forged":
        with pytest.raises(Refused, match="offline provenance verification failed"):
            verify_handoff(tmp_path, d, cipher, key)
    else:
        verified = verify_handoff(tmp_path, d, cipher, key)
        assert verified["descriptor"].endswith(d)
        repo = tmp_path / "approvals"
        for approval in repo.glob("projects/perfeng/approvals/sha256/*"):
            approval.write_bytes(b"superseded by a newer commit")
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "user.name=Ops",
                "-c",
                "user.email=ops@example.invalid",
                "commit",
                "-qam",
                "advance approvals",
            ],
            check=True,
        )
        assert verify_handoff(tmp_path, d, cipher, key) == verified
        (tmp_path / "policy.dsse.json").write_bytes(
            (tmp_path / "expired-policy.dsse.json").read_bytes()
        )
        with pytest.raises(Refused, match="expired|current|fresh"):
            verify_handoff(tmp_path, d, cipher, key)
