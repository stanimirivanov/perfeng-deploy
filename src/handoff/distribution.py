"""Acquire public installer bytes from an independently provisioned Operations environment."""

import argparse
from collections.abc import Sequence
from hashlib import sha256
from pathlib import Path
import re
import sys

from handoff.canonical_json import encode, parse_json
from handoff.errors import Refused
from handoff.trust import resolve_approval

__all__ = ["acquire", "selection", "main"]

_FILES = (
    "perfeng_handoff-0.2.0-py3-none-any.whl",
    "installer-requirements.txt",
    "installer-runbook.md",
    "mechanism-review.md",
)
_RECORD = "installer-selection.json"


def selection(files: dict[str, bytes], *, descriptor: str, revision: str) -> bytes:
    """Describe immutable public bytes without conferring approval."""
    if not re.fullmatch("sha256:[0-9a-f]{64}", descriptor) or not re.fullmatch(
        "[0-9a-f]{40}", revision
    ):
        raise Refused("invalid installer selection identity")
    if set(files) != set(_FILES) or not all(files.values()):
        raise Refused("expected the complete installer distribution")
    return encode(
        {
            "descriptor": descriptor,
            "revision": revision,
            "sha256": {name: sha256(raw).hexdigest() for name, raw in files.items()},
        }
    )


def acquire(
    source: Path, destination: Path, *, enrollment: Path, descriptor: str
) -> dict[str, object]:
    """Copy only verified bytes to a new private directory. Never execute the candidate."""
    approval = resolve_approval(enrollment, descriptor)
    expected = approval.installer_selection(enrollment)
    revision = parse_json(expected).get("revision")
    if (
        not isinstance(revision, str)
        or source.is_symlink()
        or {p.name for p in source.iterdir()} != {*_FILES, _RECORD}
    ):
        raise Refused("unexpected distribution or selection")
    snapshot = {}
    for name in (*_FILES, _RECORD):
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise Refused("expected regular installer files")
        snapshot[name] = path.read_bytes()
    record = snapshot.pop(_RECORD)
    if (
        record != expected
        or selection(snapshot, descriptor=descriptor, revision=revision) != expected
    ):
        raise Refused("installer differs from approved selection")
    destination.mkdir(mode=0o700)
    for name, data in snapshot.items():
        (destination / name).write_bytes(data)
    (destination / _RECORD).write_bytes(record)
    return {
        **parse_json(record),
        "approvalCommit": approval.approval_commit,
        "policyVersion": approval.version,
    }


def main(argv: Sequence[str] | None = None) -> int:
    """Verify the Operations handoff before opening the book or setting up the installer."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("session", type=Path)
    parser.add_argument("descriptor")
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args(argv)
    try:
        result = acquire(
            args.source,
            args.destination,
            enrollment=args.session / "enrollment",
            descriptor=args.descriptor,
        )
    except (ValueError, OSError):
        sys.stderr.write(
            "Operations: installer verification refused. Restore current approval and exact distribution, then retry into a new directory.\n"
        )
        return 1
    sys.stdout.buffer.write(encode(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
