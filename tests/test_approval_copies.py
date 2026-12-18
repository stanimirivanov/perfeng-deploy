"""Operations confirms both sources before emitting any candidate for signing."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from time import monotonic

import pytest

from handoff.cli import main
from checkout_fixtures import graph
from approvals.history import enrolled as enrolled
from handoff.trust import resolve_approval


IMAGE = "docker.io/library/debian@sha256:" + "a" * 64

DOCKER_RECORDER = """
import os
import sys

assert sys.argv[1] == "--config"
assert sys.argv[3:5] == ["--host", "unix:///var/run/docker.sock"]
args = sys.argv[5:]
if args[0] == "info":
    print("linux")
elif args[:2] == ["image", "inspect"]:
    if not args[-1].endswith("a" * 64):
        sys.exit(1)
    print("linux/amd64 null")
else:
    assert args[:7] == [
        "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
    ]
    assert args[7:15] == [
        "--user", f"{os.getuid()}:{os.getgid()}", "--no-healthcheck",
        "--workdir", "/", "--env", "HOME=/", "--entrypoint",
    ]
    assert args[15] == "/cosign"
    sources = {}
    for offset in range(16, 24, 2):
        assert args[offset] == "--mount"
        bind, source, target, mode = args[offset + 1].split(",")
        assert bind == "type=bind" and mode == "readonly"
        sources[target.split("=", 1)[1]] = source.split("=", 1)[1]
    assert set(sources) == {"/cosign", "/trusted-root.json", "/attestation.json", "/descriptor.json"}
    assert args[24].endswith("a" * 64)
    assert args[25:27] == ["verify-blob-attestation", "--offline"]
    binary = sources["/cosign"]
    os.execv(binary, [binary, *(sources.get(arg, arg) for arg in args[25:])])
"""

FRESH_INSTALLER = """
from importlib import resources
from pathlib import Path
import runpy
import sys

# These public historical signatures use the archived registry namespace.
fixture = Path(sys.argv.pop(1))
original = resources.files
resources.files = lambda name: fixture if name == "handoff.registry" else original(name)
runpy.run_module("handoff", run_name="__main__")
"""


@pytest.fixture
def offline_image(tmp_path, monkeypatch):
    real = os.environ.get("PERFENG_TEST_OFFLINE_IMAGE")
    if real:
        return real
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(f"#!{sys.executable}\n" + DOCKER_RECORDER)
    docker.chmod(0o700)
    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ["PATH"])
    return IMAGE


def approval_command(tmp_path, existing, key, first, second):
    return [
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
        str(tmp_path / "approvals"),
    ]


def refuse_unusable_recovery(args, first, second, capfd):
    second.unlink()
    assert main(args) == 1
    assert capfd.readouterr().out == ""
    second.write_bytes(b"truncated")
    assert main(args) == 1
    assert capfd.readouterr().out == ""
    second.unlink()
    second.hardlink_to(first)
    assert main(args) == 1
    assert "separate copies" in capfd.readouterr().err
    second.unlink()


@pytest.mark.integration
def test_prepare_approval_requires_recovered_content_and_reuses_original_time(
    tmp_path, capfd, archived_package_enrollment, offline_image
):
    existing, raw, key, recipient, first, second = materials(tmp_path)
    repo = tmp_path / "approvals"
    dest = next(repo.glob("projects/perfeng/approvals/sha256/*"))
    original = dest.read_bytes()
    args = approval_command(tmp_path, existing, key, first, second)
    (tmp_path / "offline-verifier-image").write_text(offline_image + "\n")
    refuse_unusable_recovery(args, first, second, capfd)
    assert dest.read_bytes() == original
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


def fresh_approval_runner(tmp_path, args):
    repo = tmp_path / "approvals"
    approval = next(repo.glob("projects/perfeng/approvals/sha256/*"))
    original = approval.read_bytes()
    head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"])
    work = tmp_path / "empty-shell"
    work.mkdir()
    fixture = Path(__file__).parent / "fixtures/operations-provenance"
    env = {name: os.environ[name] for name in ("PATH", "TMPDIR") if name in os.environ}

    def run(label):
        start = monotonic()
        result = subprocess.run(
            [sys.executable, "-IB", "-c", FRESH_INSTALLER, str(fixture), *args],
            cwd=work,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            text=True,
            timeout=180,
        )
        sys.stdout.write(
            f"{label} {monotonic() - start:.2f}s: {result.stderr.strip() or 'no prompts'}\n"
        )
        assert not list(work.iterdir())
        assert approval.read_bytes() == original
        assert (
            subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"])
            == head
        )
        assert not subprocess.check_output(
            ["git", "-C", str(repo), "status", "--porcelain"]
        )
        return result

    return run


@pytest.mark.integration
def test_fresh_installer_rechecks_offline_approval_prerequisites(
    tmp_path, archived_package_enrollment, offline_image
):
    existing, _, key, _, first, second = materials(tmp_path)
    run = fresh_approval_runner(
        tmp_path, approval_command(tmp_path, existing, key, first, second)
    )
    pin = tmp_path / "offline-verifier-image"
    root = tmp_path / "trusted-root.json"
    trust = root.read_bytes()
    unenrolled = run("missing image pin")
    pin.write_text(offline_image + "\n")
    root.unlink()
    missing = run("missing trust")
    root.write_bytes(b"stale")
    stale = run("stale trust")
    root.write_bytes(trust)
    key.chmod(0o644)
    permissions = run("identity permissions")
    key.chmod(0o600)
    pin.write_text(offline_image.split("@")[0] + "@sha256:" + "b" * 64)
    isolation = run("missing local image")
    for result, diagnostic in (
        (unenrolled, "read offline-verifier-image"),
        (missing, "cannot read trusted-root.json"),
        (stale, "trusted root mismatch"),
        (permissions, "age identity permissions invalid"),
        (isolation, "inspect offline verifier image failed"),
    ):
        assert result.returncode == 1
        assert result.stdout == ""
        assert diagnostic in result.stderr
        assert str(key) not in result.stderr
    pin.write_text(offline_image + "\n")
    restored = run("restored fresh shell")
    assert restored.returncode == 0, restored.stderr
    assert not restored.stderr
    assert json.loads(restored.stdout)["approvedAt"] == existing.approved_at.strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


@pytest.mark.integration
def test_fresh_installer_refuses_expired_approval_policy(
    tmp_path, archived_package_enrollment
):
    existing, _, key, _, first, second = materials(tmp_path)
    run = fresh_approval_runner(
        tmp_path, approval_command(tmp_path, existing, key, first, second)
    )
    (tmp_path / "policy.dsse.json").write_bytes(
        (tmp_path / "expired-policy.dsse.json").read_bytes()
    )
    result = run("expired policy")
    assert result.returncode == 1
    assert result.stdout == ""
    assert "policy outside freshness window" in result.stderr
    assert "ask Operations" in result.stderr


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
    second.write_bytes(subprocess.check_output(["age", "-r", recipient], input=raw))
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
