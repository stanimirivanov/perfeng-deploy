"""Rehearse release retention and independent Operations selection offline."""

import json
import subprocess

import pytest

from installer.journey import artifacts, DESCRIPTOR
from checkout_fixtures import enroll

WHEEL = "perfeng_handoff-0.2.0-py3-none-any.whl"
BOOK = "installer-runbook.md"
LOCK = "installer-requirements.txt"
REVIEW = "mechanism-review.md"
RECORD = "installer-selection.json"


@pytest.fixture
def tested(tmp_path):
    dist = tmp_path / "tested"
    dist.mkdir()
    for name in (WHEEL, LOCK, BOOK):
        (dist / name).write_bytes(name.encode())
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    evidence = dict(
        revision=revision, baseline="passed", artifact_sha256=artifacts(dist)
    )
    return dist, evidence


def stage(tmp_path, tested):
    from qualification.review.distribution import stage_installer

    dist, evidence = tested
    dest = tmp_path / "staged"
    stage_installer(dist, dest, descriptor=DESCRIPTOR, evidence=evidence)
    return dest


def test_stage_installer(tmp_path, tested):
    staged = stage(tmp_path, tested)
    assert artifacts(staged) == artifacts(tested[0])
    assert DESCRIPTOR in (staged / REVIEW).read_text()
    assert "Pending owner decisions" in (staged / REVIEW).read_text()
    assert set(p.name for p in staged.iterdir()) == {WHEEL, LOCK, BOOK, RECORD, REVIEW}


@pytest.mark.parametrize("change", [WHEEL, LOCK, BOOK, "extra", "revision", "baseline"])
def test_staging_refuses_substitution(tmp_path, tested, change):
    dist, evidence = tested
    if change in evidence:
        evidence[change] = "wrong"
    else:
        (dist / change).write_bytes(b"other")
    with pytest.raises(ValueError):
        stage(tmp_path, tested)
    assert not (tmp_path / "staged").exists()


def approve(root, selection, **changes):
    root.mkdir()
    package = "ghcr.io/example/releases@"
    enroll(
        root,
        package + DESCRIPTOR,
        package + "sha256:" + "a" * 64,
        installer=selection,
        **changes,
    )


def enroll_selection(source, trusted, change):
    selected = (source / RECORD).read_bytes()
    if change == "missing-approval":
        selected = None
    if change == "altered-approval":
        selected += b" "
    if change == "wrong-descriptor":
        selected = selected.replace(DESCRIPTOR.encode(), b"sha256:" + b"9" * 64)
        (source / RECORD).write_bytes(selected)
    approve(trusted, selected)
    if change == "expired":
        (trusted / "policy.dsse.json").write_bytes(
            (trusted / "expired-policy.dsse.json").read_bytes()
        )
    if change == "rollback":
        path = trusted / "enrollment.json"
        path.write_text(
            json.dumps({**json.loads(path.read_bytes()), "minimumVersion": 2})
        )
    if change == "forged":
        (trusted / "policy.dsse.json").write_bytes(b"{}")
    return selected


def substitute(source, tested, selected, change):
    if change in {WHEEL, BOOK, LOCK, REVIEW, RECORD, "extra"}:
        (source / change).write_bytes(b"replacement")
    if change == "missing":
        (source / BOOK).unlink()
    if change == "link":
        (source / BOOK).unlink()
        (source / BOOK).symlink_to(tested[0] / BOOK)
    if change == "untrusted":
        (source / WHEEL).write_bytes(b"replacement")
        import hashlib

        (source / RECORD).write_bytes(
            selected.replace(
                artifacts(tested[0])["wheel"].encode(),
                hashlib.sha256(b"replacement").hexdigest().encode(),
            )
        )


@pytest.mark.parametrize(
    "change",
    [
        "ok",
        WHEEL,
        BOOK,
        LOCK,
        REVIEW,
        RECORD,
        "missing",
        "missing-approval",
        "wrong-descriptor",
        "expired",
        "rollback",
        "forged",
        "altered-approval",
        "link",
        "extra",
        "untrusted",
    ],
)
def test_acquire_installer(tmp_path, tested, change):
    from handoff.distribution import acquire

    source = stage(tmp_path, tested)
    trusted = tmp_path / "independent"
    selected = enroll_selection(source, trusted, change)
    substitute(source, tested, selected, change)
    output = tmp_path / "verified"
    if change == "ok":
        for path in (output, tmp_path / "repeat"):
            result = acquire(source, path, enrollment=trusted, descriptor=DESCRIPTOR)
            assert result["descriptor"] == DESCRIPTOR and result["policyVersion"] == 1
            assert artifacts(path) == artifacts(tested[0])
            assert (path / RECORD).read_bytes() == selected
        return
    with pytest.raises(ValueError):
        acquire(source, output, enrollment=trusted, descriptor=DESCRIPTOR)
    assert not output.exists()


def run_staging(*args):
    import sys

    return subprocess.run(
        [sys.executable, "-m", "qualification.review.distribution", *args],
        capture_output=True,
        timeout=20,
    )


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "unreadable",
        "encoding",
        "malformed",
        "shape",
        "revision",
        "baseline",
        "digest",
    ],
)
def test_staging_evidence_refusal(tmp_path, tested, fault, existing):
    source, evidence = tested
    path = tmp_path / "runner-canary.json"
    output = tmp_path / "output-canary"
    if existing:
        output.mkdir()
        (output / RECORD).write_bytes(b"retained")

    if fault == "unreadable":
        path.mkdir()  # A directory cannot be read as a file, even as root.
    elif fault in {"encoding", "malformed", "shape"}:
        path.write_bytes(
            {
                "encoding": b'"content-canary\xff"',
                "malformed": b'{"content-canary":',
                "shape": b'["content-canary"]',
            }[fault]
        )
    elif fault != "missing":
        if fault == "digest":
            evidence["artifact_sha256"]["wheel"] = "0" * 64
        else:
            evidence[fault] = "content-canary"
        path.write_text(json.dumps(evidence))

    result = run_staging(source, output, DESCRIPTOR, path)
    assert result.returncode == 1 and result.stdout == b""
    assert result.stderr == (
        b"Installer staging refused. Restore the passing offline-journey.json "
        b"and tested installer inputs from the same workflow run, then retry.\n"
    )
    if existing:
        assert {p.name: p.read_bytes() for p in output.iterdir()} == {
            RECORD: b"retained"
        }
    else:
        assert not output.exists()


def test_staging_usage():
    help_result = run_staging("--help")
    assert help_result.returncode == 0 and not help_result.stderr
    assert b"source output descriptor evidence" in b" ".join(help_result.stdout.split())
    missing = run_staging("source", "output", DESCRIPTOR)
    assert missing.returncode == 2 and not missing.stdout
    assert b"usage:" in missing.stderr


def test_release_step_uses_same_run_inputs(tmp_path, tested):
    from hashlib import sha256
    import os
    from pathlib import Path
    import yaml

    jobs = yaml.safe_load(Path(".github/workflows/handoff.yml").read_text())["jobs"]
    steps = jobs["publish"]["steps"]
    downloads = {
        step["with"]["name"]: step["with"]["path"]
        for step in steps
        if "download-artifact" in step.get("uses", "")
    }
    assert downloads == {
        "tested-installer": "${{ runner.temp }}/tested-installer",
        "offline-installer-journey": "${{ runner.temp }}/tested-journey",
    }
    dist, evidence = tested
    dist.rename(tmp_path / "tested-installer")
    journey = tmp_path / "tested-journey"
    journey.mkdir()
    (journey / "offline-journey.json").write_text(json.dumps(evidence))
    step = next(
        s for s in steps if "qualification.review.distribution" in s.get("run", "")
    )
    assert step["env"]["DESCRIPTOR"] == "sha256:${{ steps.candidate.outputs.digest }}"
    subprocess.run(
        ["bash", "-ec", step["run"]],
        env={
            "PATH": os.environ["PATH"],
            "RUNNER_TEMP": str(tmp_path),
            "DESCRIPTOR": DESCRIPTOR,
        },
        check=True,
        timeout=20,
    )
    output = tmp_path / "selection"
    assert artifacts(output) == evidence["artifact_sha256"]
    assert {p.name for p in output.iterdir()} == {WHEEL, LOCK, BOOK, REVIEW, RECORD}
    assert json.loads((output / RECORD).read_bytes()) == {
        "descriptor": DESCRIPTOR,
        "revision": evidence["revision"],
        "sha256": {
            name: sha256((output / name).read_bytes()).hexdigest()
            for name in (WHEEL, LOCK, BOOK, REVIEW)
        },
    }


def test_verifier_usage(tmp_path):
    from installer.distribution import provision

    root = tmp_path / "operations"
    provision(root)
    work = tmp_path / "empty"
    work.mkdir()

    def invoke(*args):
        return subprocess.run(
            [root / "bin/python", "-I", "-m", "handoff.distribution", *args],
            cwd=work,
            capture_output=True,
            timeout=10,
        )

    # Monitor the provisioned process, including any attempted Git invocation.
    (site,) = root.glob("lib/python*/site-packages")
    (site / "sitecustomize.py").write_text("""
import sys

def observe(event, args):
    if event == "subprocess.Popen" or (
        event in {"open", "os.listdir", "os.scandir", "os.mkdir"}
        and "-canary" in str(args[0])
    ):
        print("verification access", file=sys.stderr)

sys.addaudithook(observe)
""")
    operands = ("session-canary", DESCRIPTOR, "source-canary", "dest-canary")
    for args in (
        (*operands, "--private-canary"),
        (*operands, "extra-canary"),
        (*operands, "--he"),
        operands[:-1],
        ("--help=private-canary",),
    ):
        result = invoke(*args)
        assert result.returncode == 2 and result.stdout == b""
        assert result.stderr == (
            b"usage: python -m handoff.distribution session descriptor source destination\n"
        )
    for alias in ("-h", "--help"):
        result = invoke(alias)
        assert result.returncode == 0 and result.stderr == b""
        assert b"session descriptor source destination" in b" ".join(
            result.stdout.split()
        )
    assert b"verification access" in invoke(*operands).stderr
    result = invoke("--", "--session", *operands[1:])
    assert result.returncode == 1 and result.stdout == b""
    assert result.stderr == (
        b"Operations: installer verification refused. Restore current approval "
        b"and exact distribution, then retry into a new directory.\n"
    )
    assert not list(work.iterdir())
