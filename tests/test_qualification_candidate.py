"""Exercise synthetic qualification at its supported command boundary."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from test_publication import clone, git

ROOT = Path(__file__).resolve().parents[1]
COMMAND = Path("qualification/candidate.py")
FIXTURE = Path("qualification/input.json")


def candidate(checkout, *args, cwd=None):
    return subprocess.run(
        [sys.executable, checkout / COMMAND, *args],
        cwd=cwd or checkout,
        capture_output=True,
    )


def assert_refused(result, output, message):
    assert result.returncode == 1
    assert message in result.stderr
    assert not result.stdout
    assert not output.exists()


def test_installed_candidate_runner_reproduces_reviewed_descriptor(tmp_path, capsys):
    from qualification import run_candidate

    # Mutmut runs the tests under a copied tree inside this Git checkout.
    checkout = Path(git(ROOT, "rev-parse", "--show-toplevel"))
    output = tmp_path / "layout"
    assert run_candidate(checkout / FIXTURE, [str(output)]) == 0
    assert (output / "descriptor.json").is_file()
    assert capsys.readouterr().out == (
        "sha256:0e12d0177a9f12771fdc702fafe5357c8fd1032c5859fbd45536bf7e942e0d43\n"
    )


@pytest.mark.parametrize("args", [(), ("layout", "extra"), ("--unknown",), ("",)])
def test_candidate_refuses_invalid_arguments(tmp_path, args):
    result = candidate(ROOT, *args, cwd=tmp_path)
    assert result.returncode == 2
    assert b"usage:" in result.stderr
    assert not result.stdout
    assert not list(tmp_path.iterdir())


@pytest.mark.integration
def test_candidate_refuses_missing_historical_object(tmp_path):
    checkout = tmp_path / "checkout"
    subprocess.run(
        ["git", "clone", "-q", "--depth=1", ROOT.as_uri(), checkout], check=True
    )
    output = tmp_path / "layout"
    assert_refused(
        candidate(checkout, output),
        output,
        b"reviewed qualification Git fixture unavailable",
    )


@pytest.mark.integration
def test_candidate_refuses_substituted_fixture_and_checksum(tmp_path):
    checkout = tmp_path / "checkout"
    clone(ROOT, checkout, "HEAD")
    fixture = checkout / FIXTURE
    reviewed = fixture.read_bytes()
    modified = reviewed + b" "
    fixture.write_bytes(modified)
    output = tmp_path / "layout"
    assert_refused(
        candidate(checkout, output), output, b"qualification source digest mismatch"
    )

    checkout_source = checkout / "src"
    expected = hashlib.sha256(reviewed).hexdigest()
    substitute = hashlib.sha256(modified).hexdigest()
    # Simulate updating the checksum shipped alongside the fixture while keeping the Git anchor.
    shutil.copytree(
        ROOT / "src",
        checkout_source,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    for module in (checkout_source / "qualification").glob("*.py"):
        contents = module.read_text()
        if expected in contents:
            module.write_text(contents.replace(expected, substitute))
    result = subprocess.run(
        [sys.executable, checkout / COMMAND, output],
        cwd=checkout,
        env={**os.environ, "PYTHONPATH": str(checkout_source)},
        capture_output=True,
    )
    assert_refused(
        result, output, b"qualification source differs from the reviewed Git blob"
    )


@pytest.mark.integration
def test_candidate_refuses_fixture_symlink(tmp_path):
    checkout = tmp_path / "checkout"
    clone(ROOT, checkout, "HEAD")
    fixture = checkout / FIXTURE
    other = fixture.with_name("other.json")
    fixture.rename(other)
    fixture.symlink_to(other.name)
    output = tmp_path / "layout"
    assert_refused(
        candidate(checkout, output),
        output,
        b"select the regular qualification/input.json file in the Deploy checkout",
    )


@pytest.mark.integration
def test_candidate_ignores_local_git_replacement(tmp_path):
    from test_publication import snapshot

    checkout = tmp_path / "checkout"
    clone(ROOT, checkout, "HEAD")
    fixture = checkout / FIXTURE
    reviewed = fixture.read_bytes()
    fixture.write_bytes(reviewed + b" ")
    replacement = snapshot(checkout)
    git(checkout, "replace", "cf701902739661e490c2efe1b491f17b0e0cd1a5", replacement)
    fixture.write_bytes(reviewed)
    output = tmp_path / "layout"
    result = candidate(checkout, output)
    assert result.returncode == 0, result.stderr
    assert result.stdout == (
        b"sha256:0e12d0177a9f12771fdc702fafe5357c8fd1032c5859fbd45536bf7e942e0d43\n"
    )
