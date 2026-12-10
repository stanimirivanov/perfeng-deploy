"""Verified checkout inputs and local approval for the disposable sync rehearsal."""

from base64 import b64decode, b64encode
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import os
import re
import shutil
import stat

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from checkout_fixtures import commit_approval, signed
from handoff import Refused
from handoff.canonical_json import encode, parse_json
from handoff.oci_release import verified_checkout
from handoff.trust import resolve_approval


LAYOUT_METADATA = ("descriptor.json", "index.json", "oci-layout")
LAYOUT_SHAPE = "retained OCI layout contains unexpected or non-regular entries"


def regular_layout(layout):
    """Require the directory and file shape of an anonymous installer output."""
    blobs = layout / "blobs"
    store = blobs / "sha256"
    metadata = tuple(layout / name for name in LAYOUT_METADATA)
    if not (
        stat.S_ISDIR(layout.lstat().st_mode)
        and {path.name for path in layout.iterdir()} == {*LAYOUT_METADATA, "blobs"}
        and stat.S_ISDIR(blobs.lstat().st_mode)
        and {path.name for path in blobs.iterdir()} == {"sha256"}
        and stat.S_ISDIR(store.lstat().st_mode)
    ):
        raise ValueError
    content = {path.name: path for path in store.iterdir()}
    if not all(
        stat.S_ISREG(path.lstat().st_mode) for path in (*metadata, *content.values())
    ):
        raise ValueError
    return metadata, content


def checkout_files(layout, descriptor, bundle):
    """List only objects reachable from the verified index and detached proof."""
    try:
        metadata, content = regular_layout(layout)
    except (OSError, ValueError):
        pytest.fail(LAYOUT_SHAPE, pytrace=False)
    try:
        graph, _ = verified_checkout(layout, descriptor, bundle)
    except (OSError, Refused):
        pytest.fail(
            "retained OCI layout differs from the reviewed descriptor or bundle",
            pytrace=False,
        )
    try:
        index = parse_json((layout / "index.json").read_bytes())
        manifests = {entry["digest"][7:] for entry in index["manifests"]}
        manifests.add(bundle.split("@")[1][7:])
        members = manifests.copy()
        for manifest in manifests:
            doc = parse_json(content[manifest].read_bytes())
            members.update(
                entry["digest"][7:] for entry in (doc["config"], *doc["layers"])
            )
        if members != content.keys():
            raise ValueError
    except (OSError, KeyError, TypeError, ValueError, Refused):
        pytest.fail(LAYOUT_SHAPE, pytrace=False)
    return graph, (*metadata, *(content[name] for name in sorted(members)))


def sync_inputs(retained, trusted_root):
    try:
        trusted = trusted_root.read_bytes()
        receipt = parse_json((retained / "receipt.json").read_bytes())
        policy = retained_statement(retained / "policy.dsse.json")
        approved = retained_statement(retained / "approval.dsse.json")
        package, digest = receipt["descriptor"].split("@")
        if (
            not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", policy["project"])
            or approved["project"] != policy["project"]
            or approved["descriptor"] != receipt["descriptor"]
            or approved["bundle"] != receipt["bundle"]
        ):
            raise ValueError
    except (OSError, KeyError, TypeError, ValueError, Refused):
        pytest.fail("retained checkout inputs are invalid", pytrace=False)
    if receipt != {
        "descriptor": os.environ.get("PERFENG_ROOT_SYNC_DESCRIPTOR"),
        "bundle": os.environ.get("PERFENG_ROOT_SYNC_BUNDLE"),
    }:
        pytest.fail(
            "retained receipt differs from the reviewed checkout selection",
            pytrace=False,
        )
    graph, paths = checkout_files(
        retained / "layout", receipt["descriptor"], receipt["bundle"]
    )
    if "sha256:" + sha256(trusted).hexdigest() != policy.get("trustedRootDigest"):
        pytest.fail(
            "PERFENG_ROOT_SYNC_TRUSTED_ROOT does not match the retained policy",
            pytrace=False,
        )
    return trusted, package, digest, policy, approved, graph, paths


def retained_statement(path):
    raw = parse_json(path.read_bytes())
    return parse_json(b64decode(raw["payload"], validate=True))


def copy_layout(source, destination, paths):
    """Copy the selected regular files into a newly created layout."""
    (destination / "blobs/sha256").mkdir(parents=True)
    try:
        for path in paths:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(path, flags), "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError
                with (destination / path.relative_to(source)).open("xb") as output:
                    shutil.copyfileobj(stream, output)
    except (OSError, ValueError):
        pytest.fail("retained OCI layout changed during copying", pytrace=False)


def disposable_approval(tmp, retained, trusted_root, cosign):
    """Copy only the verified layout and issue separate lab evidence."""
    trusted, package, digest, policy, approved, graph, paths = sync_inputs(
        retained, trusted_root
    )
    key = Ed25519PrivateKey.generate()
    enroll = tmp / "enrollment"
    local = tmp / "received"
    enroll.mkdir(mode=0o700)
    local.mkdir(mode=0o700)
    copy_layout(retained / "layout", local / "layout", paths)
    (enroll / "cosign-linux-amd64").symlink_to(cosign)
    (enroll / "trusted-root.json").write_bytes(trusted)
    (enroll / "enrollment.json").write_bytes(
        encode(
            {
                "project": policy["project"],
                "package": package,
                "minimumVersion": 1,
                "operationsKey": b64encode(
                    key.public_key().public_bytes_raw()
                ).decode(),
            }
        )
    )
    now = datetime.now(UTC) - timedelta(seconds=2)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    commit = commit_approval(
        enroll / "approvals",
        policy["project"],
        digest,
        signed(
            key,
            "application/vnd.perfeng.approval.v1+json",
            {**approved, "approvedAt": stamp},
        ),
    )
    policy.update(
        issuedAt=stamp,
        expiresAt=(now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        approvalCommit=commit,
    )
    path = enroll / "policy.dsse.json"
    path.write_bytes(signed(key, "application/vnd.perfeng.policy.v1+json", policy))
    refreshed = resolve_approval(enroll, digest)
    (local / "receipt.json").write_bytes(
        encode({"descriptor": refreshed.descriptor, "bundle": refreshed.bundle})
    )
    (local / "policy.dsse.json").write_bytes(refreshed.policy_bytes)
    (local / "approval-membership.json").write_bytes(refreshed.membership_bytes)
    (local / "approval.dsse.json").write_bytes(refreshed.approval_bytes)
    expired = signed(
        key, "application/vnd.perfeng.policy.v1+json", {**policy, "expiresAt": stamp}
    )
    return local, enroll, digest, graph, expired
