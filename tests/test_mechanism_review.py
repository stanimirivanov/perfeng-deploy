"""Review the single deployment inventory and the impact declared on a PR."""

import csv
import json
import os
import re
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
    def test_inventory_and_pull_request(self):
        rows = inventory()
        if event_file := os.environ.get("MECHANISM_REVIEW_EVENT"):
            event = json.loads(Path(event_file).read_bytes())
            verify_declaration(
                event["pull_request"]["body"] or "", rows, datetime.now(UTC).date()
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
