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
