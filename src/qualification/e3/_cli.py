"""Command interface for the disposable writer and independent Storage reviewer."""

import argparse
from collections.abc import Sequence
from pathlib import Path
from subprocess import SubprocessError  # noqa: S404 -- handle bounded tool failures
import sys

from ._audit import grant
from ._foundation import APPS, sync
from ._observation import observe
from ._roles import submit
from ._scope import Hold
from ._writer import create


def run(argv: Sequence[str] | None = None) -> int:
    """Run one role with only its own inputs and redact private failures."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    binding = commands.add_parser("grant-first-create")
    binding.add_argument("--digest", required=True)
    for name in ("registration", "enrollment", "evidence", "release"):
        binding.add_argument("--" + name, required=True, type=Path)
    writer = commands.add_parser("create")
    for name in (
        "release",
        "enrollment",
        "registration",
        "evidence",
        "writer",
        "package",
    ):
        writer.add_argument("--" + name, required=True, type=Path)
    writer.add_argument("--digest", required=True)
    for action in (writer, binding):
        action.add_argument(
            "--input", choices=("server", "reporting"), default="server"
        )
    foundation = commands.add_parser("foundation-sync")
    for name in ("release", "enrollment", "registration", "evidence", "writer"):
        foundation.add_argument("--" + name, required=True, type=Path)
    foundation.add_argument("--digest", required=True)
    foundation.add_argument("--application", choices=APPS, required=True)
    foundation.add_argument("--uid", required=True)
    roles = commands.add_parser("database-roles", aliases=["keycloak-database"])
    roles.add_argument(
        "--check-only",
        action="store_true",
        help="verify the writer and unspent claim without sealing or submitting",
    )
    for name in ("release", "enrollment", "registration", "evidence", "writer"):
        roles.add_argument("--" + name, required=True, type=Path)
    for name in ("digest", "claim-uid", "attempt"):
        roles.add_argument("--" + name, required=True)
    reviewer = commands.add_parser("observe")
    for name in ("stage", "claim", "package", "audit"):
        reviewer.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        {
            "create": create,
            "grant-first-create": grant,
            "database-roles": submit,
            "keycloak-database": submit,
            "foundation-sync": sync,
            "observe": observe,
        }[args.action](args)
    except Hold as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        SubprocessError,
    ):
        sys.stderr.write(
            "Input or transport unverified; hold for independent recovery\n"
        )
        return 1
    return 0
