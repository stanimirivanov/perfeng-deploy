"""Review the single deployment inventory and the impact declared on a PR."""

import argparse
import csv
import json
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, date, datetime
from pathlib import Path

TABLE = Path(__file__).resolve().parents[1] / "docs" / "deployment-mechanisms.csv"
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


def inventory():
    with TABLE.open(encoding="utf-8", newline="") as stream:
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
    if row["scope"] not in {"shipped", "candidate", "retired"}:
        raise ValueError("unknown deployment scope")
    if (
        row["class"] not in {"standard", "custom"}
        or row["disposition"] not in DECISIONS
    ):
        raise ValueError("unknown classification or disposition")
    if row["class"] == "custom" and row["disposition"].startswith("accept"):
        if not (row["owner_acceptance"] or "").startswith("https://"):
            raise ValueError(
                "accepted custom mechanism requires an owner decision link"
            )
        date.fromisoformat(row["review_by"] or "")


def verify_declaration(body, rows, today):
    visible = re.sub(r"<!--.*?(?:-->|$)", "", body, flags=re.DOTALL)
    lines = [
        line.strip() for line in visible.splitlines() if line.startswith("Mechanisms:")
    ]
    if len(lines) != 1:
        raise ValueError("declare exactly one Mechanisms: line in the PR body")
    impact = lines[0].removeprefix("Mechanisms:").strip()
    if re.fullmatch(r"none\s+[—-]\s+\S.*", impact):
        return
    for name in impact.split(","):
        row = rows.get(name.strip())
        if row is None:
            raise ValueError("declare inventory IDs or 'none — <specific reason>'")
        if row["scope"] == "retired":
            continue
        if row["disposition"] == "pending":
            raise ValueError(f"{row['id']} needs a disposition before merge")
        if row["class"] == "custom" and (
            not row["disposition"].startswith("accept")
            or date.fromisoformat(row["review_by"]) < today
        ):
            raise ValueError(f"{row['id']} needs current owner acceptance before merge")


class TestMechanismReview(unittest.TestCase):
    def test_inventory(self):
        inventory()

    def test_declaration_command(self):
        rows = inventory()
        standard = next(
            name
            for name, row in rows.items()
            if row["class"] == "standard" and row["disposition"] == "accept"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input"
            for option, content, status, diagnostic in (
                ("--pr-body", f"Mechanisms: {standard}", 0, "passed"),
                (
                    "--event",
                    json.dumps({"pull_request": {"body": f"Mechanisms: {standard}"}}),
                    0,
                    "passed",
                ),
                ("--pr-body", "", 1, "exactly one Mechanisms:"),
                ("--pr-body", "Mechanisms: unknown", 1, "inventory IDs"),
                ("--event", "{}", 1, "pull_request.body"),
                ("--event", "not JSON", 1, "invalid JSON"),
            ):
                with self.subTest(option=option, content=content):
                    path.write_text(content)
                    result = subprocess.run(
                        [sys.executable, __file__, option, str(path)],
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
        with self.assertRaisesRegex(ValueError, "current owner acceptance"):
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


def declaration_body(path, event):
    """Read the same explicit declaration input locally and in Actions."""
    text = path.read_text(encoding="utf-8")
    if not event:
        return text
    try:
        payload = json.loads(text)
    except ValueError:
        raise ValueError("event contains invalid JSON") from None
    if not isinstance(payload, dict) or not isinstance(
        payload.get("pull_request"), dict
    ):
        raise ValueError("event must contain pull_request.body")
    body = payload["pull_request"].get("body")
    if body is None:
        return ""
    if not isinstance(body, str):
        raise ValueError("event pull_request.body must be text")
    return body


def main():
    """Check a saved PR body or Actions event without credentials or network."""
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument(
        "--pr-body", type=Path, help="saved proposed or current PR body"
    )
    inputs.add_argument("--event", type=Path, help="GitHub pull_request event JSON")
    args = parser.parse_args()
    try:
        body = declaration_body(args.pr_body or args.event, args.event is not None)
        verify_declaration(body, inventory(), datetime.now(UTC).date())
    except (OSError, ValueError, csv.Error) as error:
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
