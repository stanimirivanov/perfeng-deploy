"""Command interface for the disposable writer and independent Storage reviewer."""

import argparse
from collections.abc import Sequence
from pathlib import Path
from subprocess import SubprocessError  # noqa: S404 -- handle bounded tool failures
import sys

from handoff.canonical_json import encode, parse_json
from handoff.errors import Refused
from handoff.delivery.checkout import approved_checkout
from ._preflight import preflight
from ._ci_run import submit_run
from ._workload import destinations
from ._upgrade import upgrade
from ._audit import grant
from ._foundation import APPS, sync
from ._observation import observe
from ._migration import review_capture
from ._roles import submit
from ._scope import Hold
from ._writer import create


def database_observation(args: argparse.Namespace) -> None:
    """Emit the unsigned DBA portion for private review only."""
    record = parse_json(args.capture.read_bytes())
    report = parse_json(args.preview.read_bytes())
    sys.stdout.buffer.write(encode(review_capture(record, args.enrollment, report)))


def project_scope(args: argparse.Namespace) -> None:
    """Print the local namespaces required by the approved workload graph."""
    checked = approved_checkout(args.release, args.digest, args.enrollment)
    sys.stdout.buffer.write(encode(destinations(checked)) + b"\n")


def add_dispatch_routes(
    commands: "argparse._SubParsersAction[argparse.ArgumentParser]",
) -> None:
    for route in ("foundation-sync", "workload-sync"):
        dispatch = commands.add_parser(route)
        for name in ("release", "enrollment", "registration", "evidence", "writer"):
            dispatch.add_argument("--" + name, required=True, type=Path)
        dispatch.add_argument("--digest", required=True)
        dispatch.add_argument(
            "--application",
            choices=APPS if route == "foundation-sync" else None,
            required=True,
        )
        dispatch.add_argument("--uid", required=True)
        if route == "workload-sync":
            mode = dispatch.add_mutually_exclusive_group()
            mode.add_argument("--retry-finished")
            mode.add_argument("--upgrade-console-from", metavar="PREVIOUS_GRAPH_DIGEST")


def add_session_routes(
    commands: "argparse._SubParsersAction[argparse.ArgumentParser]",
) -> None:
    """Register routes bound to the approved disposable session."""
    migration = commands.add_parser("migration-observation")
    migration.add_argument("capture", type=Path)
    migration.add_argument("enrollment", type=Path)
    migration.add_argument("preview", type=Path)
    check = commands.add_parser("preflight")
    check.add_argument("session", type=Path)
    mode = check.add_mutually_exclusive_group()
    mode.add_argument("--fresh-target")
    mode.add_argument("--live-writer", type=Path)
    console = commands.add_parser("upgrade-console")
    console.add_argument("session", type=Path)
    ci = commands.add_parser("submit-run")
    ci.add_argument("session", type=Path)
    ci.add_argument("--ci-key", required=True, type=Path)
    ci.add_argument("--ca", required=True, type=Path)
    mode = ci.add_mutually_exclusive_group(required=True)
    mode.add_argument("--start", action="store_true")
    mode.add_argument("--resume", action="store_true")
    ci.add_argument("--drop-ack", action="store_true")


def run(argv: Sequence[str] | None = None) -> int:
    """Run one role with only its own inputs and redact private failures."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    scope = commands.add_parser("workload-destinations")
    for key in ("release", "enrollment"):
        scope.add_argument("--" + key, type=Path, required=True)
    scope.add_argument("--digest", required=True)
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
    add_session_routes(commands)
    add_dispatch_routes(commands)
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
    for name in ("stage", "claim", "package", "audit", "enrollment"):
        reviewer.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        {
            "create": create,
            "grant-first-create": grant,
            "database-roles": submit,
            "keycloak-database": submit,
            "foundation-sync": sync,
            "workload-sync": sync,
            "upgrade-console": upgrade,
            "submit-run": submit_run,
            "preflight": preflight,
            "workload-destinations": project_scope,
            "observe": observe,
            "migration-observation": database_observation,
        }[args.action](args)
    except (Hold, Refused) as exc:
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
