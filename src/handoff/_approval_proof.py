"""Verify retained Git commit/tree membership at the Operations policy pin."""

import base64
import hashlib
import re
from collections.abc import Callable

from handoff.canonical_json import encode, parse_json
from handoff.errors import Refused


def _check(condition: object) -> None:
    if not condition:
        raise Refused("invalid approval membership proof")


def _oid(kind: str, raw: bytes) -> str:
    # Operations policy specifies a full SHA-1 Git commit object ID.
    return hashlib.sha1(
        f"{kind} {len(raw)}\0".encode() + raw, usedforsecurity=False
    ).hexdigest()


def _child(tree: bytes, name: bytes, mode: bytes) -> str:
    start = 0
    selected = None
    while start < len(tree):
        end = tree.find(b"\0", start)
        _check(start < end <= len(tree) - 21)
        header = tree[start:end].split(b" ", 1)
        _check(len(header) == 2)
        oid = tree[end + 1 : end + 21]
        if header[1] == name:
            _check(header[0] == mode and selected is None)
            selected = oid.hex()
        start = end + 21
    if selected is None:
        raise Refused("approval unavailable at policy commit")
    return selected


def membership(
    commit: str,
    project: str,
    digest: str,
    read: Callable[[str, str], bytes],
    *,
    installer: bool = False,
) -> tuple[bytes, bytes]:
    """Collect and verify only the Git objects from policy commit to approval leaf."""
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise Refused("invalid approval commit")
    retained = []

    def load(kind: str, oid: str) -> bytes:
        raw = read(kind, oid)
        _check(len(raw) <= 256 * 1024 and _oid(kind, raw) == oid)
        retained.append(base64.b64encode(raw).decode("ascii"))
        return raw

    raw_commit = load("commit", commit)
    root = re.match(rb"tree ([0-9a-f]{40})\n", raw_commit)
    if root is None:
        raise Refused("invalid approval commit tree")
    oid = root[1].decode("ascii")
    for folder in ("projects", project, "approvals", "sha256"):
        oid = _child(load("tree", oid), folder.encode(), b"40000")
    suffix = "installer" if installer else "dsse"
    oid = _child(load("tree", oid), f"{digest[7:]}.{suffix}.json".encode(), b"100644")
    # Keep the exact signed envelope alongside the proof, avoiding duplicate storage.
    proof = encode({"objects": retained})
    raw = read("blob", oid)
    _check(len(raw) <= 256 * 1024 and _oid("blob", raw) == oid)
    return raw, proof


def replay(
    commit: str, project: str, digest: str, proof: bytes, blob: bytes
) -> tuple[bytes, bytes]:
    """Revalidate original Git objects without an executable or repository."""
    _check(len(proof) <= 3 * 1024 * 1024)
    parsed = parse_json(proof)
    records = parsed.get("objects")
    if not isinstance(records, list) or len(records) != 6:
        raise Refused("invalid approval membership proof")

    def read(kind: str, _: str) -> bytes:
        if kind == "blob":
            return blob
        try:
            return base64.b64decode(records.pop(0), validate=True)
        except (ValueError, TypeError) as exc:
            raise Refused("invalid approval membership encoding") from exc

    return membership(commit, project, digest, read)
