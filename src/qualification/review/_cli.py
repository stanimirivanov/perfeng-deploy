"""Review the single deployment inventory and the impact declared on a PR."""

import argparse
from collections.abc import Sequence
from datetime import UTC, date, datetime
import os
from pathlib import Path
import subprocess  # noqa: S404 -- translate tool refusals
import sys
import tarfile
from zipfile import BadZipFile
from handoff.errors import Refused
from ._inventory import Inventory
from ._report import review_report
from ._repository import TABLE, compare_inventory, declaration_input, git
from ._boundaries import OBSERVATIONS, check_proposal_boundaries


def emit_review(text: str, event: Path | None) -> None:
    sys.stdout.write(text)
    sys.stdout.flush()
    if event and (summary := os.environ.get("GITHUB_STEP_SUMMARY")):
        with Path(summary).open("a", encoding="utf-8") as output:
            output.write(text)


def review(args: argparse.Namespace, today: date) -> None:
    if args.release_scope is not None:
        Inventory.parse(git("show", f"HEAD:{TABLE}")).check_scope(
            args.release_scope, today
        )
        sys.stdout.write(
            "No expired exceptions in selected scope. No publication authority.\n"
        )
        return
    request = declaration_input(args.pr_body or args.event, args.base)
    diff = compare_inventory(request.base, request.head)
    report = review_report(diff.previous, diff.current, diff.paths, today)
    report += f"\nMerge base `{diff.common}` → head `{request.head}`\n"
    emit_review(report, args.event)
    if args.check_report and args.check_report.read_text(encoding="utf-8") != report:
        raise Refused(
            "stale review report: regenerate for this base, head and UTC date"
        )
    if args.report:
        args.report.write_text(report, encoding="utf-8")
    diff.current.verify(request.body, today, base=diff.previous)
    check_proposal_boundaries(diff.current.rows, request.head)
    checked = sorted(
        name for name, row in diff.current.rows.items() if row.scope == "proposal-only"
    )
    held = sorted(set(checked).difference(OBSERVATIONS))
    if held:
        emit_review("\nInstalled holds verified: " + ", ".join(held) + "\n", args.event)
    for name in checked:
        if name in OBSERVATIONS:
            emit_review(
                f"\nExcluded command and adjacent installed behavior verified: {name} via {OBSERVATIONS[name]}\n",
                args.event,
            )
    sys.stdout.write("Deployment mechanism classification passed.\n")


def main(argv: Sequence[str] | None = None, *, today: date | None = None) -> int:
    """Compare committed inventory rows and verify any offline proposal boundaries."""
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument(
        "--pr-body", type=Path, help="saved proposed or current PR body"
    )
    inputs.add_argument("--event", type=Path, help="GitHub pull_request event JSON")
    parser.add_argument("--base", help="target branch ref or SHA for local preflight")
    inputs.add_argument(
        "--release-scope", help="check expiry for comma-separated release IDs only"
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--report", type=Path)
    output.add_argument("--check-report", type=Path)
    args = parser.parse_args(argv)
    if args.release_scope is not None and (args.report or args.check_report):
        parser.error("report output requires a PR comparison")
    if (args.pr_body is not None) != (args.base is not None):
        parser.error("--base is required with --pr-body and inferred with --event")
    try:
        review(args, today or datetime.now(UTC).date())
    except (
        OSError,
        Refused,
        UnicodeError,
        subprocess.SubprocessError,
        tarfile.TarError,
        BadZipFile,
    ) as error:
        sys.stderr.write(f"Deployment mechanism classification refused: {error}\n")
        sys.stderr.write(
            "Update the PR Mechanisms: declaration and affected inventory rows. "
            "See docs/decisions/0004-standard-substrates.md. "
            "Do not invent owner acceptance or weaken a production gate.\n"
        )
        return 1
    return 0
