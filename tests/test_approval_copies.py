"""Operations confirms both sources before emitting any candidate for signing."""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from handoff.cli import main
from checkout_fixtures import graph
from test_operations_approval import enrolled as enrolled
from handoff.trust import resolve_approval


@pytest.mark.integration
def test_prepare_approval_requires_recovered_content_and_reuses_original_time(
    tmp_path, capfd, archived_package_enrollment
):
    existing, raw, key, recipient, first, second = materials(tmp_path)
    repo = tmp_path / "approvals"
    dest = next(repo.glob("projects/perfeng/approvals/sha256/*"))
    original = dest.read_bytes()
    args = [
        "prepare-approval",
        str(tmp_path),
        existing.descriptor,
        existing.bundle,
        "--primary",
        str(first),
        "--recovery",
        str(second),
        "--identity",
        str(key),
        "--approval-checkout",
        str(repo),
    ]
    second.write_bytes(b"truncated")
    assert main(args) == 1
    assert capfd.readouterr().out == ""
    second.unlink()
    second.hardlink_to(first)
    assert main(args) == 1
    assert "separate copies" in capfd.readouterr().err
    second.unlink()
    second.write_bytes(subprocess.check_output(["age", "-r", recipient], input=raw))
    assert main(args) == 0
    payload = json.loads(capfd.readouterr().out)
    assert payload["approvedAt"] == existing.approved_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert dest.read_bytes() == original
    dest.unlink()
    assert main(args) == 1
    assert "Operations resolution" in capfd.readouterr().err
    new_repo = tmp_path / "new-authoring"
    subprocess.run(["git", "init", "-q", str(new_repo)], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(new_repo),
            "-c",
            "user.name=Ops",
            "-c",
            "user.email=ops@example.invalid",
            "commit",
            "--allow-empty",
            "-qm",
            "initialize Operations authoring",
        ],
        check=True,
    )
    args[-1] = str(new_repo)
    assert main(args) == 1
    assert "approval checkout" in capfd.readouterr().err
    assert not dest.exists()


def materials(tmp_path):
    cosign = os.environ.get("PERFENG_TEST_COSIGN")
    if not cosign or not shutil.which("age-keygen") or not shutil.which("age"):
        pytest.skip("pinned Cosign and system age required")
    digest, raw = graph(tmp_path, "real")
    existing = resolve_approval(tmp_path, digest)
    (tmp_path / "cosign-linux-amd64").unlink()
    (tmp_path / "cosign-linux-amd64").symlink_to(Path(cosign).resolve())
    key = tmp_path / "identity"
    subprocess.run(
        ["age-keygen", "-o", str(key)], stderr=subprocess.DEVNULL, check=True
    )
    recipient = subprocess.check_output(
        ["age-keygen", "-y", str(key)], text=True
    ).strip()
    first = tmp_path / "primary.age"
    second = tmp_path / "restored.age"
    first.write_bytes(subprocess.check_output(["age", "-r", recipient], input=raw))
    return existing, raw, key, recipient, first, second


def test_conflicting_or_removed_approval_waits_for_operations(enrolled):
    from datetime import UTC, datetime, timedelta
    from handoff import Refused
    from handoff.trust import Candidate

    root, _, policy, approved, _, save = enrolled
    now = datetime.now(UTC)
    policy.update(
        issuedAt=(now - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        expiresAt=(now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    save()
    repo = root / "approvals"

    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "user.name=Ops",
                "-c",
                "user.email=ops@example.invalid",
                *args,
            ],
            text=True,
        ).strip()

    git("commit", "--allow-empty", "-qm", "advance authoring without changing approval")
    original_candidate = Candidate.from_policy(
        root, approved["descriptor"], approved["bundle"]
    )
    assert original_candidate.signing_payload(root, repo) == approved
    new_ref = approved["descriptor"].split("@")[0] + "@sha256:" + "c" * 64
    assert (
        Candidate.from_policy(root, new_ref, approved["bundle"]).signing_payload(
            root, repo
        )["descriptor"]
        == new_ref
    )
    descendant = git("rev-parse", "HEAD")
    policy["approvalCommit"] = descendant
    save()
    git("switch", "--quiet", "--detach", "HEAD~1")
    with pytest.raises(Refused, match="approval checkout"):
        Candidate.from_policy(
            root, approved["descriptor"], approved["bundle"]
        ).signing_payload(root, repo)
    git("switch", "--quiet", "--detach", descendant)
    other = approved["bundle"].split("@")[0] + "@sha256:" + "a" * 64
    candidate = Candidate.from_policy(root, approved["descriptor"], other)
    with pytest.raises(Refused, match="conflicts"):
        candidate.signing_payload(root, repo)
    file = next(repo.glob("projects/perfeng/approvals/sha256/*"))
    file.unlink()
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
            "remove original approval",
        ],
        check=True,
    )
    with pytest.raises(Refused, match="removed"):
        candidate.signing_payload(root, repo)
