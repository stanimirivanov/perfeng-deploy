"""Supply independently installed Operations tools and a synthetic approved selection."""

from importlib.util import find_spec
from pathlib import Path
import os
import shutil
import subprocess
import sys
from zipfile import ZipFile

import json
from installer.journey import artifacts
from installer.book import DISTRIBUTION
from installer.laptop import exercise


def provision(root):
    """Simulate prior enrollment without importing or installing the candidate wheel."""
    subprocess.run(
        [sys.executable, "-I", "-m", "venv", "--without-pip", root],
        check=True,
        timeout=30,
    )
    (site,) = root.glob("lib/python*/site-packages")
    trusted = Path(__file__).resolve().parents[2] / "src/handoff"
    shutil.copytree(
        trusted, site / "handoff", ignore=shutil.ignore_patterns("__pycache__")
    )
    for package in (
        "yaml",
        "jwt",
        "cryptography",
        "cffi",
        "pycparser",
        "_cffi_backend",
    ):
        origin = Path(find_spec(package).origin)
        if origin.name == "__init__.py":
            shutil.copytree(origin.parent, site / package)
        else:
            shutil.copyfile(origin, site / origin.name)


def prepare(dist, tmp_path, env):
    root = tmp_path / "operations"
    provision(root)
    source = tmp_path / "download"
    env.update(OPERATIONS_ENV=str(root), INSTALLER_ARCHIVE=str(source))
    checkout = Path(__file__).resolve().parents[2]

    def approve(descriptor):
        # The producer runs separately with simulated journey evidence. Only
        # its public output crosses into the isolated Operations session.
        evidence = tmp_path / "fixture-journey.json"
        revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=checkout, text=True, timeout=10
        ).strip()
        evidence.write_text(
            json.dumps(
                dict(
                    baseline="passed",
                    revision=revision,
                    artifact_sha256=artifacts(dist),
                )
            )
        )
        subprocess.run(
            [
                sys.executable,
                "-m",
                "qualification.review.distribution",
                dist,
                source,
                descriptor,
                evidence,
            ],
            cwd=checkout,
            env={"PATH": env["PATH"], "PYTHONPATH": str(checkout / "src")},
            check=True,
            timeout=30,
        )
        return (source / "installer-selection.json").read_bytes()

    return approve


def older_wheel(path):
    if old := os.environ.get("PERFENG_OLDER_WHEEL"):
        return Path(old).read_bytes()
    # Keep the distribution name, version and metadata. Replace a verifier body.
    other = path.with_suffix(".other")
    with ZipFile(path) as original, ZipFile(other, "w") as replacement:
        for name in original.namelist():
            data = original.read(name)
            if name == "handoff/installer/_migration.py":
                data = b'raise RuntimeError("superseded verifier")'
            replacement.writestr(name, data)
    data = other.read_bytes()
    other.unlink()
    return data


def refusals(tmp_path, env):
    source = Path(env["INSTALLER_ARCHIVE"])
    for member in sorted(source.iterdir()):
        saved = member.read_bytes()
        member.write_bytes(
            older_wheel(member) if member.suffix == ".whl" else saved + b" "
        )
        exercise(DISTRIBUTION, tmp_path, env, refused="installer verification refused")
        assert not Path(env["INSTALLER_FILES"]).exists()
        assert not Path(env["INSTALL_ENV"]).exists()
        member.write_bytes(saved)
    enrollment = Path(env["CHECKOUT_SESSION"]) / "enrollment"
    policy = enrollment / "policy.dsse.json"
    original = policy.read_bytes()
    policy.unlink()
    for replacement in (
        None,
        b"{}",
        (enrollment / "expired-policy.dsse.json").read_bytes(),
    ):
        if replacement is not None:
            policy.write_bytes(replacement)
        exercise(DISTRIBUTION, tmp_path, env, refused="installer verification refused")
    policy.write_bytes(original)
    exercise(
        DISTRIBUTION,
        tmp_path,
        env | {"DESCRIPTOR_DIGEST": "sha256:" + "0" * 64},
        refused="installer verification refused",
    )
    assert not Path(env["INSTALLER_FILES"]).exists()
    assert not Path(env["INSTALL_ENV"]).exists()
