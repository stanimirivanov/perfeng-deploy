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
        "tests/test_installer_wheel.py::test_foundation_writer_excluded",
    ),
    "storage-server-dispatch-recovery": (
        (
            "qualification/e3/",
            "server-dispatch-policy.yaml",
        ),
        "tests/test_installer_wheel.py::test_storage_writer_excluded",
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
    names = [name.strip() for name in impact.split(",")]
    if len(set(names)) != len(names):
        raise ValueError("duplicate mechanism ID in declaration")
    return set(names)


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


STAGES = (
    "Qualification",
    "Publication",
    "Signing",
    "Acquisition qualification",
    "Approval",
    "Acquisition",
    "Offline verification",
    "Preflight",
    "Root preview",
    "Root create",
    "Root sync",
    "Stage verification",
    "Storage credential qualification",
    "Foundation inputs",
    "Foundation sync",
    "Native preparation",
    "Workload sync",
    "Run",
)


def check_scope(rows, scope, today):
    """Refuse expired exceptions in an explicit release subset. Never authorize publication."""
    selected = {name.strip() for name in scope.split(",")}
    if unknown := selected - rows.keys():
        raise ValueError("unknown release mechanisms: " + ", ".join(sorted(unknown)))
    if overdue := sorted(name for name in selected if expired(rows[name], today)):
        raise ValueError("expired release exceptions: " + ", ".join(overdue))


def check_report(saved, generated):
    if saved != generated:
        raise ValueError(
            "stale review report: regenerate for this base, head and UTC date"
        )


def expired(row, today):
    return bool(row["review_by"]) and date.fromisoformat(row["review_by"]) < today


def source_hits(rows, paths):
    for name, row in rows.items():
        for location in row["location"].split(" | "):
            path = location.partition("#")[0]
            if path in paths or (
                path.endswith("/") and any(p.startswith(path) for p in paths)
            ):
                yield f"{name} ({location})"


def delta(base, rows, paths):
    changed = sorted(name for name, row in rows.items() if row != base.get(name))
    removed = sorted(base.keys() - rows.keys())
    hits = sorted(set(source_hits(base, paths)) | set(source_hits(rows, paths)))
    lines = ["## Mechanism changes", "Changed IDs: " + (", ".join(changed) or "none")]
    if removed:
        lines.append("Deleted IDs (restore as retired): " + ", ".join(removed))
    for name in changed:
        fields = [
            key for key in FIELDS if rows[name][key] != base.get(name, {}).get(key)
        ]
        row = rows[name]
        detail = ", ".join(fields) if name in base else "new"
        lines.append(
            f"- {name} ({row['owner']}, {row['stage']}, {row['disposition']}) — {detail}. {row['guarantee']}"
        )
    lines.extend(
        [
            "",
            "Source matches for human review: " + (", ".join(hits) or "none"),
            "",
            "Suggested minimum declaration (review source matches separately)",
            "",
            "`Mechanisms: " + (", ".join(changed) or "none — <explain why>") + "`",
        ]
    )
    return lines


def review_row(row):
    availability = "unverified"
    if row["scope"] == "proposal-only":
        availability = "excluded (required)"
    action = row["guarantee"].replace("|", "&#124;")
    return f"| {row['id']} | {row['owner']} | {row['scope']} | {row['disposition']} | {availability} | {action} |"


def review_report(base, rows, paths, today):
    active = [r for r in rows.values() if r["scope"] != "retired"]
    retired = sorted(rows.keys() - {r["id"] for r in active})
    pending = [r for r in active if r["disposition"] == "pending"]
    conditions = sum(r["disposition"] == "accept-with-conditions" for r in active)
    lines = delta(base, rows, paths)
    lines.extend(
        [
            "",
            f"## Register on {today} — {len(rows)} mechanisms, {len(pending)} pending, {conditions} conditional",
            "",
            "Register-wide review dates (independent of this PR)",
        ]
    )
    for row in sorted(active, key=lambda r: r["review_by"]):
        if row["review_by"]:
            state = "expired" if expired(row, today) else "due"
            lines.append(
                f"- {row['id']} ({row['owner']}) {state} {row['review_by']} — {row['owner_acceptance']}"
            )
    lines.extend(["", "### Pending owner decisions"])
    for row in pending:
        lines.append(
            f"- {row['id']} ({row['owner']}): {row['rationale']} — {row['follow_up']}"
        )
    lines.extend(
        [
            "",
            "<details><summary>Operator stages and installed availability</summary>",
            "",
        ]
    )
    stages = {r["stage"] for r in active}
    for stage in (*STAGES, *sorted(stages.difference(STAGES))):
        if stage in stages:
            lines.extend(
                [
                    "",
                    f"### {stage}",
                    "",
                    "| ID | Owner | Scope | Decision | Installed availability | Operator action |",
                    "| --- | --- | --- | --- | --- | --- |",
                ]
            )
            lines.extend(review_row(r) for r in active if r["stage"] == stage)
    lines.extend(
        [
            "",
            "</details>",
            "",
            f"<details><summary>Retired ({len(retired)})</summary>",
            "",
            ", ".join(retired),
            "",
            "</details>",
        ]
    )
    return "\n".join(lines) + "\n"


class TestMechanismReview(unittest.TestCase):
    def test_review_summary(self):
        rows = inventory(
            git("show", "2cd6f911d9995e5904667abd901a44fdf34b74b9:" + str(TABLE))
        )
        report = review_report(rows, rows, set(), date(2026, 12, 16))
        self.assertIn("56 mechanisms", report)
        self.assertIn("8 pending", report)
        self.assertIn("1 conditional", report)
        self.assertIn("checkout-signing-authority", report)
        self.assertIn("2027-01-09", report)
        self.assertLess(report.index("### Preflight"), report.index("### Root create"))
        self.assertIn("<details>", report)
        self.assertIn("proposal-only | pending | excluded", report)
        self.assertIn("shipped | pending | unverified", report)
        self.assertIn(
            "55 mechanisms",
            review_report(
                rows, dict(list(rows.items())[1:]), set(), date(2026, 12, 16)
            ),
        )

    def test_expiry_and_stale_report(self):
        rows = inventory(
            git("show", "2cd6f911d9995e5904667abd901a44fdf34b74b9:" + str(TABLE))
        )
        name = "checkout-signing-authority"
        due = date(2027, 1, 9)
        later = date(2027, 1, 10)
        before = review_report(rows, rows, set(), due)
        after = review_report(rows, rows, {".github/workflows/publish.yml"}, later)
        self.assertIn("expired 2027-01-09", after)
        self.assertIn(
            "Source matches for human review: checkout-signing-authority", after
        )
        verify_declaration("Mechanisms: none — editorial", rows, later, base=rows)
        check_scope(rows, name, due)
        check_scope(rows, "checkout-root-create", later)
        with self.assertRaisesRegex(ValueError, "expired.*checkout-signing-authority"):
            check_scope(rows, name, later)
        with self.assertRaisesRegex(ValueError, "unknown"):
            check_scope(rows, "unregistered", later)
        with self.assertRaisesRegex(ValueError, "stale"):
            check_report(before, after)

    def test_reject_duplicate_and_deleted_ids(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            declared_ids("Mechanisms: changed, changed")
        with self.assertRaisesRegex(ValueError, "retain removed"):
            require_inventory_changes(set(), {"deleted": {}}, {})
        text = (ROOT / TABLE).read_text()
        with self.assertRaisesRegex(ValueError, "unique"):
            inventory(text + text.splitlines()[1] + "\n")

    def test_accidentally_packaged_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            wheel = Path(directory) / "fixture.whl"
            with ZipFile(wheel, "w") as archive:
                archive.writestr("qualification/e3/_writer.py", "raise RuntimeError")
            with self.assertRaisesRegex(ValueError, "offline implementation"):
                check_wheel(wheel, PROPOSAL_BOUNDARIES)

    def test_review_artifact_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            base, _, script = declaration_test_repo(repo)
            body = repo / "body"
            body.write_text("Mechanisms: changed")
            report = repo / "report"
            command = [
                sys.executable,
                str(script),
                "--pr-body",
                str(body),
                "--base",
                base,
            ]
            subprocess.run(
                [*command, "--report", str(report)],
                check=True,
                capture_output=True,
                timeout=10,
            )
            verify = [*command, "--check-report", str(report)]
            subprocess.run(verify, check=True, capture_output=True, timeout=10)
            report.write_text("stale")
            result = subprocess.run(verify, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"stale review report", result.stderr)

    def test_expired_release_scope_command(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            _, _, script = declaration_test_repo(repo)
            rows = inventory((repo / TABLE).read_text())
            rows["changed"].update(
                {
                    "class": "custom",
                    "owner_acceptance": "https://example.org/decision",
                    "review_by": "2000-01-01",
                }
            )
            commit_inventory(repo, repo / TABLE, rows.values())
            command = [sys.executable, str(script), "--release-scope"]
            blocked = subprocess.run(
                [*command, "unchanged,changed"], capture_output=True, timeout=10
            )
            self.assertEqual(blocked.returncode, 1)
            self.assertIn(b"expired release exceptions: changed", blocked.stderr)
            subprocess.run(
                [*command, "unchanged"], check=True, capture_output=True, timeout=10
            )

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
                        env={
                            **os.environ,
                            "GITHUB_STEP_SUMMARY": str(repo / "summary"),
                        },
                        timeout=10,
                        check=False,
                    )
                    if option == "--event" and status == 0:
                        self.assertIn(
                            "Changed IDs: changed", (repo / "summary").read_text()
                        )
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertIn(diagnostic, result.stdout + result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    if "changed inventory rows" in diagnostic:
                        self.assertIn("Mechanisms: changed", result.stdout)
                        self.assertTrue(
                            result.stdout.startswith("## Mechanism changes")
                        )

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
    paths = set(
        git("diff", "--no-renames", "--name-only", "-z", common, head).split("\0")
    )
    return (
        common,
        inventory(git("show", f"{common}:{TABLE}")),
        inventory(git("show", f"{head}:{TABLE}")),
        paths,
    )


def emit_review(text, event):
    sys.stdout.write(text)
    sys.stdout.flush()
    if event and (summary := os.environ.get("GITHUB_STEP_SUMMARY")):
        with Path(summary).open("a", encoding="utf-8") as output:
            output.write(text)


def review(args, today):
    if args.release_scope is not None:
        check_scope(inventory(git("show", f"HEAD:{TABLE}")), args.release_scope, today)
        sys.stdout.write(
            "No expired exceptions in selected scope. No publication authority.\n"
        )
        return
    body, base, head = declaration_input(args.pr_body or args.event, args.base)
    common, base_rows, head_rows, paths = compare_inventory(base, head)
    report = review_report(base_rows, head_rows, paths, today)
    report += f"\nMerge base `{common}` → head `{head}`\n"
    emit_review(report, args.event)
    if args.check_report:
        check_report(args.check_report.read_text(encoding="utf-8"), report)
    if args.report:
        args.report.write_text(report, encoding="utf-8")
    verify_declaration(body, head_rows, today, base=base_rows)
    check_proposal_boundaries(head_rows, head)
    checked = sorted(
        name for name, row in head_rows.items() if row["scope"] == "proposal-only"
    )
    if checked:
        result = "\nInstalled holds verified: " + ", ".join(checked) + "\n"
        emit_review(result, args.event)
    sys.stdout.write("Deployment mechanism classification passed.\n")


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


def check_wheel(wheel, checks):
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
    check_wheel(wheel, checks)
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
import qualification
import pytest

assert Path(handoff.__file__).is_relative_to(Path(os.environ['PYTHONPATH']))

assert Path(qualification.__file__).is_relative_to(Path(os.environ['PYTHONPATH']))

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
        env={
            **os.environ,
            "PYTHONPATH": str(installed),
            "PERFENG_BOUNDARY_WHEEL": str(installed),
        },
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
    inputs.add_argument(
        "--release-scope", help="check expiry for comma-separated release IDs only"
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--report", type=Path)
    output.add_argument("--check-report", type=Path)
    args = parser.parse_args()
    if args.release_scope is not None and (args.report or args.check_report):
        parser.error("report output requires a PR comparison")
    if (args.pr_body is not None) != (args.base is not None):
        parser.error("--base is required with --pr-body and inferred with --event")
    try:
        review(args, datetime.now(UTC).date())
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
    return 0


if __name__ == "__main__":
    sys.exit(main())
