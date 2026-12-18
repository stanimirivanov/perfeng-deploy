"""Compare the shipped lookup and the experimental TUF client on the same bytes."""

from datetime import timedelta
import json
import shutil

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tuf.api import exceptions
from checkout_fixtures import signed

from handoff.errors import Refused
from handoff.trust import resolve_approval
from .history import APPROVAL, POLICY, B, D, NOW, enrolled as enrolled
from .repository import Repository


@pytest.mark.parametrize("age,remaining", [(12, 0), (24, 24), (25, 23)])
def test_deadline(enrolled, age, remaining):
    root, _, policy, _, _, save = enrolled
    approval = resolve_approval(root, D, now=NOW)
    policy.update(
        issuedAt=(NOW - timedelta(hours=age)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        expiresAt=(NOW + timedelta(hours=remaining)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    save()
    with pytest.raises(Refused):
        resolve_approval(root, D, now=NOW)
    repo = Repository()
    repo.publish(policy, approval.approval_bytes)
    with pytest.raises(exceptions.ExpiredMetadataError):
        repo.read(root / "client", D, approval.approval_bytes)


def retain(directory, approval):
    directory.mkdir()
    (directory / "approval.dsse.json").write_bytes(approval.approval_bytes)
    (directory / "approval-membership.json").write_bytes(approval.membership_bytes)


@pytest.mark.parametrize("source", ["primary", "restored"])
def test_offline_lookup(enrolled, source):
    root, _, policy, _, _, save = enrolled
    approval = resolve_approval(root, D, now=NOW)
    repo = Repository()
    repo.publish(policy, approval.approval_bytes)
    for name in ("primary", "restored"):
        retain(root / name, approval)
    (root / "approvals").rename(root / "unavailable")
    other = "primary" if source == "restored" else "restored"
    (root / other).rename(root / "absent")
    copy = root / source
    cache = root / "cache"
    raw = (copy / "approval.dsse.json").read_bytes()
    assert resolve_approval(root, D, now=NOW, retained=copy).approval_bytes == raw
    assert repo.read(cache, D, raw) == raw
    assert repo.requests == [
        "2.root.json",
        "timestamp.json",
        "3.snapshot.json",
        "3.targets.json",
    ]
    with pytest.raises(Refused):
        resolve_approval(root, B, now=NOW, retained=copy)
    assert repo.read(cache, B, raw) is None
    assert repo.requests[4:] == ["2.root.json", "timestamp.json"]
    policy["deniedReleases"] = [D]
    policy["version"] += 1
    save()
    repo.publish(policy, raw)
    with pytest.raises(Refused):
        resolve_approval(root, D, now=NOW, retained=copy)
    assert repo.read(cache, D, raw) is None


@pytest.mark.parametrize("field", ["deniedSigners", "deniedReleases"])
def test_withdrawal_and_rollback(enrolled, field):
    root, _, policy, _, _, save = enrolled
    raw = resolve_approval(root, D, now=NOW).approval_bytes
    repo = Repository()
    cache = root / "cache"
    repo.publish(policy, raw)
    assert repo.read(cache, D, raw) == raw
    old = repo.files.copy()
    current = root / "policy.dsse.json"
    old_policy = current.read_bytes()
    policy[field] = [policy["signer"] if field == "deniedSigners" else D]
    policy["version"] += 1
    save()
    repo.publish(policy, raw)
    with pytest.raises(Refused):
        resolve_approval(root, D, now=NOW)
    assert repo.read(cache, D, raw) is None
    restored = shutil.copytree(cache, root / "restored-cache")
    repo.files = old
    with pytest.raises(exceptions.BadVersionNumberError):
        repo.read(cache, D, raw)
    with pytest.raises(exceptions.BadVersionNumberError):
        repo.read(restored, D, raw)
    # A fresh root alone has no knowledge of the withdrawal.
    assert repo.read(root / "empty", D, raw) == raw
    current.write_bytes(old_policy)
    # A signed v3 also remains eligible under an unchanged enrollment floor.
    assert resolve_approval(root, D, now=NOW).version == 3
    enrollment = root / "enrollment.json"
    record = json.loads(enrollment.read_bytes())
    enrollment.write_text(json.dumps({**record, "minimumVersion": 4}))
    with pytest.raises(Refused, match="below enrolled version"):
        resolve_approval(root, D, now=NOW)


@pytest.mark.parametrize("role", ["timestamp", "targets"])
def test_wrong_signer(enrolled, role):
    root, _, policy, approval, commit, save = enrolled
    raw = resolve_approval(root, D, now=NOW).approval_bytes
    other = Ed25519PrivateKey.generate()
    if role == "targets":
        raw = signed(other, APPROVAL, approval)
        policy["approvalCommit"] = commit(raw)
        save()
    else:
        (root / "policy.dsse.json").write_bytes(signed(other, POLICY, policy))
    with pytest.raises(Refused, match="signature"):
        resolve_approval(root, D, now=NOW)
    repo = Repository()
    repo.publish(policy, raw, wrong_role=role)
    with pytest.raises(exceptions.UnsignedMetadataError):
        repo.read(root / "cache", D, raw)


def test_timestamp_alone_has_no_age_limit(enrolled):
    root, _, policy, *_ = enrolled
    raw = resolve_approval(root, D, now=NOW).approval_bytes
    deadline = NOW + timedelta(hours=12)
    with pytest.raises(Refused):
        resolve_approval(root, D, now=deadline)
    repo = Repository()
    repo.clock -= timedelta(hours=12)
    repo.publish(policy, raw, cap=False)
    assert repo.read(root / "uncapped", D, raw) == raw
    repo.publish(policy, raw)
    with pytest.raises(exceptions.ExpiredMetadataError):
        repo.read(root / "capped", D, raw)


def test_interrupted_refresh_and_substitution(enrolled):
    root, _, policy, *_ = enrolled
    approval = resolve_approval(root, D, now=NOW)
    raw = approval.approval_bytes
    repo = Repository()
    repo.publish(policy, raw)
    cache = root / "cache"
    snapshot = repo.files.pop("3.snapshot.json")
    with pytest.raises(exceptions.DownloadHTTPError):
        repo.read(cache, D, raw)
    assert (cache / "timestamp.json").exists()
    assert not (cache / "targets.json").exists()
    repo.files["3.snapshot.json"] = snapshot
    retain(root / "retained", approval)
    altered = raw + b" "
    (root / "retained/approval.dsse.json").write_bytes(altered)
    with pytest.raises(Refused):
        resolve_approval(root, D, now=NOW, retained=root / "retained")
    with pytest.raises(exceptions.LengthOrHashMismatchError):
        repo.read(cache, D, altered)
    assert repo.read(cache, D, raw) == raw


@pytest.mark.parametrize("timestamp_only", [True, False])
def test_refresh_key_can_extend_stale_selection(enrolled, timestamp_only):
    root, _, policy, *_ = enrolled
    raw = resolve_approval(root, D, now=NOW).approval_bytes
    repo = Repository()
    repo.clock -= timedelta(hours=12)
    repo.publish(policy, raw, timestamp_only=timestamp_only)
    cache = root / "expired"
    with pytest.raises(exceptions.ExpiredMetadataError):
        repo.read(cache, D, raw)
    previous = repo.files.copy()
    repo.renew_timestamp()
    assert [k for k in previous if previous[k] != repo.files[k]] == ["timestamp.json"]
    if timestamp_only:
        assert repo.read(cache, D, raw) == raw
    else:
        with pytest.raises(exceptions.ExpiredMetadataError):
            repo.read(cache, D, raw)
    with pytest.raises(Refused):
        resolve_approval(root, D, now=NOW + timedelta(hours=12))


def test_target_signature_does_not_replace_operations_signature(enrolled):
    root, _, policy, approval, commit, save = enrolled
    raw = signed(Ed25519PrivateKey.generate(), APPROVAL, approval)
    policy["approvalCommit"] = commit(raw)
    save()
    with pytest.raises(Refused, match="signature"):
        resolve_approval(root, D, now=NOW)
    repo = Repository()
    repo.publish(policy, raw)
    assert repo.read(root / "cache", D, raw) == raw
