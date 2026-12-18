"""Operations approval qualification using a private local Git history and synthetic keys."""

import json
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from checkout_fixtures import signed
from handoff.errors import Refused
from handoff.trust import resolve_approval

from approvals.history import APPROVAL, B, D, NOW, PACKAGE, POLICY, enrolled as enrolled


def test_selects_approval_from_exact_signed_commit(enrolled):
    root, key, _, approval, commit, _ = enrolled
    commit(signed(key, APPROVAL, {**approval, "bundle": f"{PACKAGE}@{D}"}))
    result = resolve_approval(root, D, now=NOW)
    assert (result.descriptor, result.bundle) == (f"{PACKAGE}@{D}", f"{PACKAGE}@{B}")
    assert result.approval_bytes == signed(key, APPROVAL, approval)


@pytest.mark.parametrize(
    "change",
    [
        {"version": 2},
        {"version": True},
        {"issuedAt": "2026-12-01T12:00:01Z"},
        {"expiresAt": "2026-12-01T12:00:00Z"},
        {"issuedAt": "2026-11-30T12:00:00Z"},
        {"deniedReleases": [D]},
        {"deniedReleases": ["latest"]},
        {
            "deniedSigners": [
                "https://github.com/tenant/project/.github/workflows/publish.yml@refs/heads/main"
            ]
        },
        {"project": "another-project"},
        {"trustedRootDigest": "unpinned"},
        {"approvalCommit": "main"},
        {"deniedSigners": {}},
        {"approvalCommit": "0" * 40},
        {"futureMandatoryField": True},
        {"issuedAt": "yesterday"},
        {"expiresAt": "2026-02-31T12:00:00Z"},
    ],
)
def test_refuses_unusable_policy(enrolled, change):
    root, _, policy, _, _, save = enrolled
    policy.update(change)
    save()
    with pytest.raises(Refused):
        resolve_approval(root, D, now=NOW)


@pytest.mark.parametrize(
    "change",
    [
        {"bundle": f"ghcr.io/another/releases@{B}"},
        {"bundle": PACKAGE + "@latest"},
        {"descriptor": f"{PACKAGE}@{B}"},
        {"project": "other"},
        {"approvedAt": "2026-12-01T10:00:00Z"},
    ],
)
def test_refuses_valid_signature_with_wrong_approval(enrolled, change):
    root, key, policy, approval, commit, save = enrolled
    policy["approvalCommit"] = commit(signed(key, APPROVAL, {**approval, **change}))
    save()
    with pytest.raises(Refused):
        resolve_approval(root, D, now=NOW)


@pytest.mark.parametrize(
    "substitution",
    ["publisher", "policy-as-approval", "unsigned", "corrupt", "missing"],
)
def test_accepts_only_operations_envelope_at_selected_path(enrolled, substitution):
    root, key, policy, approval, commit, save = enrolled
    if substitution == "missing":
        digest = B
    else:
        digest = D
        raw = {
            "publisher": signed(Ed25519PrivateKey.generate(), APPROVAL, approval),
            "policy-as-approval": signed(key, POLICY, approval),
            "unsigned": json.dumps(
                {"payloadType": APPROVAL, "payload": "e30=", "signatures": []}
            ).encode(),
            "corrupt": json.dumps(
                {"payloadType": APPROVAL, "payload": "!#", "signatures": [{"sig": "!"}]}
            ).encode(),
        }[substitution]
        policy["approvalCommit"] = commit(raw)
        save()
    with pytest.raises(Refused):
        resolve_approval(root, digest, now=NOW)


def test_rechecks_time_and_revocation_after_dispatch(enrolled):
    root, _, policy, _, _, save = enrolled
    assert resolve_approval(root, D, now=NOW).version == 3
    with pytest.raises(Refused):
        resolve_approval(root, D, now=NOW + timedelta(hours=12))
    policy["deniedReleases"] = [D]
    save()
    with pytest.raises(Refused):
        resolve_approval(root, D, now=NOW)


@pytest.mark.parametrize(
    "change",
    [
        {"package": "ghcr.io/tenant/../bad"},
        {"operationsKey": "c2hvcnQ="},
        {"project": "../bad"},
        {"minimumVersion": None},
        {"unexpected": "field"},
        {"project": None},
    ],
)
def test_refuses_unusable_enrollment(enrolled, change):
    root, *_ = enrolled
    path = root / "enrollment.json"
    enrollment = json.loads(path.read_bytes())
    path.write_text(json.dumps({**enrollment, **change}))
    with pytest.raises(Refused):
        resolve_approval(root, D, now=NOW)


def test_bound_trust_record_reads(enrolled):
    root, *_ = enrolled
    (root / "policy.dsse.json").write_bytes(b"x" * (256 * 1024 + 1))
    with pytest.raises(Refused, match="size limit"):
        resolve_approval(root, D, now=NOW)
    (root / "policy.dsse.json").unlink()
    with pytest.raises(Refused, match="unavailable"):
        resolve_approval(root, D, now=NOW)


def test_refuses_approval_without_trusted_policy_signature(enrolled):
    root, _, policy, *_ = enrolled
    (root / "policy.dsse.json").write_bytes(
        signed(Ed25519PrivateKey.generate(), POLICY, policy)
    )
    with pytest.raises(Refused, match="signature"):
        resolve_approval(root, D, now=NOW)
