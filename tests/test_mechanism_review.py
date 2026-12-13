"""Review the single deployment inventory and the impact declared on a PR."""

import argparse
import csv
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import UTC, date, datetime
from pathlib import Path
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[1]
TABLE = Path("docs/deployment-mechanisms.csv")
FIELDS = [
    "id",
    "stage",
    "scope",
    "location",
    "guarantee",
    "substrate",
    "version",
    "class",
    "standard_alternative",
    "owner",
    "disposition",
    "conformance",
    "follow_up",
    "rationale",
    "owner_acceptance",
    "review_by",
]
DECISIONS = {"accept", "accept-with-conditions", "replace", "pending"}
# Each entry lists checkout-only files and the regression that must pass against the wheel.
MIGRATION_FIXTURES = ("migration_wire.py", "test_migration.py")
POLICY_FIXTURES = (
    "_policy_publication.py",
    "policy_publication_lab.py",
    "policy_publication_s3.py",
    "_policy_s3.py",
    "policy_publication_wire.py",
    "test_policy_publication.py",
)
PROPOSAL_BOUNDARIES = {
    "database-roles-dispatch": (
        ("qualification/e3/",),
        "tests/test_database_roles.py::test_installed_roles_refuses_submission_after_valid_preview",
    ),
    "checkout-foundation-sync-dispatch": (
        ("qualification/e3/",),
        "tests/test_stage_verifier.py::test_each_due_row_requires_current_owner_evidence",
    ),
    "storage-server-dispatch-recovery": (
        (
            "qualification/e3/",
            "server-dispatch-policy.yaml",
        ),
        "tests/test_stage_verifier.py::test_new_01_corrects_omitted_server_input_without_writes",
    ),
    "preparation-migration-dispatch-hold": (
        ("migration_dispatch_model.py", *MIGRATION_FIXTURES),
        "tests/test_migration.py::test_installed_migration_refuses_submit_without_api_calls",
    ),
    "preparation-migration-effect-attribution": (
        ("migration_ledger_model.py", *MIGRATION_FIXTURES),
        "tests/test_migration.py::test_lost_create_ack_recovers_original_job_and_sql_effect",
    ),
    "preparation-baseline-policy-write-gate": (
        POLICY_FIXTURES,
        "tests/test_policy_publication.py::test_installed_policy_publication_holds_write",
    ),
    "preparation-baseline-policy-recovery-verdict": (
        POLICY_FIXTURES,
        "tests/test_policy_publication.py::test_installed_policy_publication_holds_checkpoint",
    ),
}


def inventory(text=None):
    if text is None:
        text = (ROOT / TABLE).read_text(encoding="utf-8")
    with io.StringIO(text, newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        if reader.fieldnames != FIELDS:
            raise ValueError("unexpected deployment inventory columns")
        rows = list(reader)
    indexed = {row["id"]: row for row in rows}
    if not indexed or len(indexed) != len(rows):
        raise ValueError("inventory must contain unique mechanism IDs")
    for row in rows:
        validate_row(row)
    return indexed


def validate_row(row):
    if (
        None in row
        or None in row.values()
        or not all(row[field].strip() for field in FIELDS[:-2])
    ):
        raise ValueError("missing or extra deployment inventory field")
    if not re.fullmatch(r"[a-z][a-z0-9-]*", row["id"]):
        raise ValueError("invalid inventory ID")
    if row["scope"] not in {"shipped", "candidate", "retired", "proposal-only"}:
        raise ValueError("unknown deployment scope")
    if (
        row["class"] not in {"standard", "custom"}
        or row["disposition"] not in DECISIONS
    ):
        raise ValueError("unknown classification or disposition")
    if row["scope"] == "proposal-only" and (
        (row["class"], row["disposition"]) != ("custom", "pending")
        or row["owner_acceptance"]
        or row["review_by"]
    ):
        raise ValueError(
            f"{row['id']} proposal-only requires a pending custom decision"
        )
    if row["class"] == "custom" and row["disposition"].startswith("accept"):
        if not (row["owner_acceptance"] or "").startswith("https://"):
            raise ValueError(
                "accepted custom mechanism requires an owner decision link"
            )
        date.fromisoformat(row["review_by"] or "")


def declared_ids(body):
    visible = re.sub(r"<!--.*?(?:-->|$)", "", body, flags=re.DOTALL)
    lines = [
        line.strip() for line in visible.splitlines() if line.startswith("Mechanisms:")
    ]
    if len(lines) != 1:
        raise ValueError("declare exactly one Mechanisms: line in the PR body")
    impact = lines[0].removeprefix("Mechanisms:").strip()
    if re.fullmatch(r"none\s+[—-]\s+\S.*", impact):
        return set()
    return {name.strip() for name in impact.split(",")}


def require_inventory_changes(declared, base, head):
    if removed := base.keys() - head.keys():
        raise ValueError(f"retain removed inventory rows: {', '.join(sorted(removed))}")
    changed = {name for name, row in head.items() if base.get(name) != row}
    if omitted := changed - declared:
        raise ValueError(
            f"declare changed inventory rows: {', '.join(sorted(omitted))}"
        )


def require_disposition(row, previous, today):
    if row["scope"] in {"retired", "proposal-only"}:
        return
    promoted = previous.get("scope") == "proposal-only"
    if row["disposition"] == "pending" and not promoted:
        raise ValueError(f"{row['id']} needs a disposition before merge")
    if (promoted or row["class"] == "custom") and (
        row["class"] != "custom"
        or not row["disposition"].startswith("accept")
        or date.fromisoformat(row["review_by"]) < today
    ):
        raise ValueError(
            f"{row['id']} needs current scoped owner acceptance before merge"
        )


def verify_declaration(body, rows, today, *, base=None):
    declared = declared_ids(body)
    if base is not None:
        require_inventory_changes(declared, base, rows)
    for name in sorted(declared):
        row = rows.get(name)
        if row is None:
            raise ValueError("declare inventory IDs or 'none — <specific reason>'")
        require_disposition(row, (base or {}).get(name, {}), today)


class TestMechanismReview(unittest.TestCase):
    def test_inventory(self):
        inventory()

    def test_declaration_command(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            base, head, script = declaration_test_repo(repo)
            path = repo / "input"
            for option, content, status, diagnostic in (
                ("--pr-body", "Mechanisms: changed", 0, "passed"),
                (
                    "--pr-body",
                    "Mechanisms: none — documentation",
                    1,
                    "changed inventory rows: changed",
                ),
                (
                    "--pr-body",
                    "Mechanisms: unchanged",
                    1,
                    "changed inventory rows: changed",
                ),
                ("--pr-body", "", 1, "exactly one Mechanisms:"),
                ("--pr-body", "Mechanisms: changed, unknown", 1, "inventory IDs"),
                ("--event", "{}", 1, "pull_request.body"),
                ("--event", "not JSON", 1, "invalid JSON"),
                ("--event", pr_event(base, head, "Mechanisms: changed"), 0, "passed"),
                (
                    "--event",
                    pr_event(base, head, "Mechanisms: unchanged"),
                    1,
                    "changed inventory rows: changed",
                ),
                (
                    "--event",
                    pr_event(base, base, "Mechanisms: changed"),
                    1,
                    "checked-out PR head",
                ),
            ):
                with self.subTest(option=option, content=content):
                    path.write_text(content)
                    args = ["--base", base] if option == "--pr-body" else []
                    result = subprocess.run(
                        [sys.executable, str(script), option, str(path), *args],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertIn(diagnostic, result.stdout + result.stderr)
                    self.assertNotIn("Traceback", result.stderr)

    def test_incomplete_or_expired_custom_exception(self):
        row = dict.fromkeys(FIELDS, "example")
        row.update(
            id="custom-rule", scope="shipped", disposition="accept-with-conditions"
        )
        row["class"] = "custom"
        with self.assertRaisesRegex(ValueError, "owner decision"):
            validate_row(row)
        row.update(
            owner_acceptance="https://example.org/decision", review_by="2027-01-15"
        )
        validate_row(row)
        verify_declaration(
            "Mechanisms: custom-rule", {"custom-rule": row}, date(2027, 1, 15)
        )
        with self.assertRaisesRegex(ValueError, "current scoped owner acceptance"):
            verify_declaration(
                "Mechanisms: custom-rule", {"custom-rule": row}, date(2027, 1, 16)
            )

    def test_pull_request_declarations(self):
        today = date(2026, 12, 9)
        rows = {
            "example": {
                "id": "example",
                "scope": "shipped",
                "class": "standard",
                "disposition": "accept",
            },
            "undecided": {
                "id": "undecided",
                "scope": "candidate",
                "class": "custom",
                "disposition": "pending",
            },
        }
        for body in (
            "Mechanisms: example",
            "Mechanisms: none — correct a spelling error",
        ):
            verify_declaration(body, rows, today)
        for body in (
            "",
            "Mechanisms:",
            "Mechanisms: none —",
            "Mechanisms: unknown",
            "Mechanisms: undecided",
            "<!-- Mechanisms: example -->",
            "Mechanisms: example\nMechanisms: example",
        ):
            with self.subTest(body=body), self.assertRaises(ValueError):
                verify_declaration(body, rows, today)

    def test_pending_custom_proposal_cannot_be_promoted_without_acceptance(self):
        proposal = {
            "id": "example",
            "scope": "proposal-only",
            "class": "custom",
            "disposition": "pending",
        }
        for head in (
            {**proposal, "scope": "shipped"},
            {
                **proposal,
                "scope": "candidate",
                "class": "standard",
                "disposition": "accept",
            },
        ):
            with (
                self.subTest(head=head),
                self.assertRaisesRegex(ValueError, "owner acceptance"),
            ):
                verify_declaration(
                    "Mechanisms: example",
                    {"example": head},
                    date(2026, 12, 9),
                    base={"example": proposal},
                )


def pr_event(base, head, body):
    return json.dumps(
        {"pull_request": {"base": {"sha": base}, "head": {"sha": head}, "body": body}}
    )


def declaration_test_repo(repo):
    table = repo / TABLE
    script = repo / "tests" / Path(__file__).name
    table.parent.mkdir()
    script.parent.mkdir()
    script.write_bytes(Path(__file__).read_bytes())
    git("init", "-q", cwd=repo)
    unchanged = dict.fromkeys(FIELDS, "example")
    unchanged.update(
        id="unchanged",
        scope="shipped",
        disposition="accept",
        owner_acceptance="",
        review_by="",
    )
    unchanged["class"] = "standard"
    changed = {**unchanged, "id": "changed"}
    base = commit_inventory(repo, table, [unchanged, changed])
    head = commit_inventory(
        repo, table, [unchanged, {**changed, "rationale": "Revised rationale"}]
    )
    return base, head, script


def commit_inventory(repo, table, rows):
    with table.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    git("add", str(TABLE), cwd=repo)
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.org",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "Fixture inventory",
        cwd=repo,
    )
    return git("rev-parse", "HEAD", cwd=repo).strip()


def declaration_input(path, base):
    """Read the saved body and base ref or the immutable Actions event pair."""
    text = path.read_text(encoding="utf-8")
    head = git("rev-parse", "HEAD").strip()
    if base is not None:
        return text, base, head
    try:
        payload = json.loads(text)
    except ValueError:
        raise ValueError("event contains invalid JSON") from None
    if not isinstance(payload, dict) or not isinstance(
        payload.get("pull_request"), dict
    ):
        raise ValueError("event must contain pull_request.body")
    pr = payload["pull_request"]
    body = pr.get("body")
    if body is not None and not isinstance(body, str):
        raise ValueError("event pull_request.body must be text")
    try:
        base_sha, head_sha = (pr[key]["sha"] for key in ("base", "head"))
    except (KeyError, TypeError):
        raise ValueError("event must contain pull_request base and head SHAs") from None
    if (
        head_sha != head
        or not isinstance(base_sha, str)
        or not re.fullmatch(r"[a-f0-9]{40}", base_sha)
    ):
        raise ValueError("event base or checked-out PR head does not match")
    return body or "", base_sha, head


def git(*args, cwd=ROOT):
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, timeout=30, check=True
    ).stdout


def compare_inventory(base, head):
    base = git(
        "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"
    ).strip()
    common = git("merge-base", base, head).strip()
    return tuple(inventory(git("show", f"{ref}:{TABLE}")) for ref in (common, head))


def check_proposal_boundaries(rows, head):
    checks = {}
    for row in rows.values():
        if row["scope"] == "proposal-only":
            name = row["id"]
            if name not in PROPOSAL_BOUNDARIES:
                raise ValueError(f"{name} needs a registered installed boundary check")
            checks[name] = PROPOSAL_BOUNDARIES[name]
    if not checks:
        return
    with tempfile.TemporaryDirectory(prefix="perfeng-proposal-") as temp:
        scratch = Path(temp)
        tree = scratch / "source"
        snapshot = subprocess.run(
            ["git", "archive", head],
            cwd=ROOT,
            capture_output=True,
            timeout=30,
            check=True,
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(snapshot)) as archive:
            archive.extractall(tree, filter="data")
        installed = build_proposal_wheel(tree, scratch, checks)
        run_installed_boundaries(tree, installed, checks)


def build_proposal_wheel(tree, scratch, checks):
    dist = scratch / "dist"
    subprocess.run(
        ["uv", "build", "--wheel", "--no-sources", "--out-dir", str(dist)],
        cwd=tree,
        timeout=120,
        check=True,
    )
    (wheel,) = dist.glob("*.whl")
    installed = scratch / "installed"
    with ZipFile(wheel) as package:
        paths = package.namelist()
        shipped = {Path(path).name for path in paths}
        for name, (offline_files, _) in checks.items():
            if shipped.intersection(offline_files) or any(
                path.startswith(prefix)
                for prefix in offline_files
                if prefix.endswith("/")
                for path in paths
            ):
                raise ValueError(
                    f"{name} offline implementation is in the shipped wheel"
                )
    subprocess.run(
        ["uv", "pip", "install", "--no-deps", "--target", str(installed), str(wheel)],
        cwd=tree,
        timeout=60,
        check=True,
    )
    return installed


def run_installed_boundaries(tree, installed, checks):
    # A missing dependency, skipped case or zero collected tests must fail closed.
    runner = """
import sys
from pathlib import Path
import os
import handoff
import pytest

assert Path(handoff.__file__).is_relative_to(Path(os.environ['PYTHONPATH']))

class BoundaryResults:
    passed = 0

    def pytest_runtest_logreport(self, report):
        if report.when == 'call' and report.passed:
            self.passed += 1

results = BoundaryResults()
status = pytest.main(['-q', *sys.argv[1:]], plugins=[results])
sys.exit(status or results.passed != len(sys.argv[1:]))
"""
    tests = [test for _, test in checks.values()]
    result = subprocess.run(
        [sys.executable, "-P", "-c", runner, *tests],
        cwd=tree,
        env={**os.environ, "PYTHONPATH": str(installed)},
        timeout=120,
        check=False,
    )
    if result.returncode:
        raise ValueError(f"installed boundary check failed for {', '.join(checks)}")


def main():
    """Compare committed inventory rows and verify any offline proposal boundaries."""
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument(
        "--pr-body", type=Path, help="saved proposed or current PR body"
    )
    inputs.add_argument("--event", type=Path, help="GitHub pull_request event JSON")
    parser.add_argument("--base", help="target branch ref or SHA for local preflight")
    args = parser.parse_args()
    if (args.pr_body is not None) != (args.base is not None):
        parser.error("--base is required with --pr-body and inferred with --event")
    try:
        body, base, head = declaration_input(args.pr_body or args.event, args.base)
        base_rows, head_rows = compare_inventory(base, head)
        verify_declaration(body, head_rows, datetime.now(UTC).date(), base=base_rows)
        check_proposal_boundaries(head_rows, head)
    except (
        OSError,
        ValueError,
        csv.Error,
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
    sys.stdout.write("Deployment mechanism classification passed.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
