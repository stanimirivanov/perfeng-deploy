"""Pack the fixed, content-addressed ConfigMap fixture for Operations qualification."""

import argparse
from collections.abc import Sequence
import hashlib
import json
import os
import shutil
import subprocess  # noqa: S404 -- read pinned local Git objects
from pathlib import Path
import sys

from handoff.models import Record, ReleaseInputs
from handoff.oci_release import build_layout

REVISION = "cf701902739661e490c2efe1b491f17b0e0cd1a5"
FIXTURE = Path("qualification/input.json")
BLOB = "f49f350ec420aeafc28f16a1d9cb30a6a5020b90"
FIXTURE_SIZE = 1972  # Bytes in the pinned blob.
SHA256 = "8640e3fd2a399295da15cbe072e0a259548fab41d4b5efc34c7ade0eba915a4f"
REPOSITORY = "https://github.com/stanimirivanov/perfeng-deploy.git"


def _git(checkout: Path, *args: str) -> bytes:
    git = shutil.which("git")
    if git is None:
        raise ValueError("Git is required for qualification fixture verification")
    try:
        return subprocess.check_output(  # noqa: S603 -- static Git plumbing arguments
            [Path(git).resolve(), "--no-replace-objects", "-C", checkout, *args],
            env={
                "GIT_ALLOW_PROTOCOL": "",
                "GIT_NO_LAZY_FETCH": "1",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CEILING_DIRECTORIES": str(checkout.parent),
            },
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        raise ValueError("reviewed qualification Git fixture unavailable") from None


def _verified_fixture(path: Path) -> bytes:
    path = path.absolute()
    root = path.parent.parent
    checkout = root.resolve()
    if (
        path != root / FIXTURE
        or not path.is_file()
        or path.resolve() != checkout / FIXTURE
    ):
        raise ValueError(
            "select the regular qualification/input.json file in the Deploy checkout"
        )
    contents = bytearray()
    # Keep the byte limit at the file boundary, including the overflow sentinel.
    with path.open("rb", buffering=0) as source:
        while (remaining := FIXTURE_SIZE + 1 - len(contents)) and (
            chunk := source.read(remaining)
        ):
            contents.extend(chunk)
    if len(contents) != FIXTURE_SIZE:
        raise ValueError(
            f"qualification source size mismatch (expected {FIXTURE_SIZE} bytes)"
        )
    raw = bytes(contents)
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("qualification source digest mismatch")
    entry = f"100644 blob {BLOB}\t{FIXTURE.as_posix()}\0".encode()
    if (
        _git(checkout, "cat-file", "-t", REVISION) != b"commit\n"
        or _git(
            checkout, "ls-tree", "--full-tree", "-z", REVISION, "--", FIXTURE.as_posix()
        )
        != entry
    ):
        raise ValueError("reviewed qualification Git fixture unavailable")
    if raw != _git(checkout, "cat-file", "blob", BLOB):
        raise ValueError("qualification source differs from the reviewed Git blob")
    return raw


def _fixture(path: Path) -> ReleaseInputs:
    raw = _verified_fixture(path)
    source = json.loads(raw)
    return ReleaseInputs(
        source["root"],
        source["selection"],
        source["deliveries"],
        REVISION,
        [Record(revision=REVISION, **row) for row in source["graph"]],
        [],
        [
            dict(
                row,
                repository=REPOSITORY,
                revision=REVISION,
                source=FIXTURE.as_posix(),
            )
            for row in source["applications"]
        ],
    )


def build_candidate(fixture: Path, output: Path) -> str:
    """Build the synthetic OCI layout from a Deploy checkout with the reviewed fixture."""
    return build_layout(_fixture(fixture), output)


def run_candidate(fixture: Path, argv: Sequence[str] | None = None) -> int:
    """Run the checkout's candidate command with its explicit fixture path."""
    parser = argparse.ArgumentParser(
        description="Build the reviewed synthetic checkout candidate."
    )
    parser.add_argument("output", metavar="OUTPUT", help="new OCI layout directory")
    args = parser.parse_args(argv)
    if not args.output:
        parser.error("OUTPUT must be a non-empty path")
    try:
        descriptor = build_candidate(fixture, Path(args.output))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    sys.stdout.write(descriptor + "\n")
    return 0
