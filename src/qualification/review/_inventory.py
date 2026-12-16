"""Validate the canonical register and enforce scoped ADR 0004 decisions."""

from __future__ import annotations

import csv
from collections.abc import Mapping
from dataclasses import dataclass, fields
from datetime import date
import io
import re
from types import MappingProxyType
from handoff.errors import Refused


@dataclass(frozen=True, slots=True)
class Mechanism:
    """One validated CSV record. Preserve exact field text for the PR diff."""

    id: str
    stage: str
    scope: str
    location: str
    guarantee: str
    substrate: str
    version: str
    classification: str
    standard_alternative: str
    owner: str
    disposition: str
    conformance: str
    follow_up: str
    rationale: str
    owner_acceptance: str
    review_by: str

    def expired(self, today: date) -> bool:
        """The review date itself remains eligible."""
        return bool(self.review_by) and date.fromisoformat(self.review_by) < today


Rows = Mapping[str, Mechanism]
COLUMNS = {
    f.name: "class" if f.name == "classification" else f.name for f in fields(Mechanism)
}
DECISIONS = {"accept", "accept-with-conditions", "replace", "pending"}


def parse_row(values: list[str]) -> Mechanism:
    if len(values) != len(COLUMNS) or not all(v.strip() for v in values[:-2]):
        raise Refused("missing or extra deployment inventory field")
    row = Mechanism(*values)
    if row.review_by:
        try:
            date.fromisoformat(row.review_by)
        except ValueError as exc:
            raise Refused(f"{row.id} requires a valid review date") from exc
    validate_row(row)
    return row


def validate_row(row: Mechanism) -> None:
    if not re.fullmatch(r"[a-z][a-z0-9-]*", row.id):
        raise Refused("invalid inventory ID")
    if row.scope not in {"shipped", "candidate", "retired", "proposal-only"}:
        raise Refused("unknown deployment scope")
    if (
        row.classification not in {"standard", "custom"}
        or row.disposition not in DECISIONS
    ):
        raise Refused("unknown classification or disposition")
    if row.scope == "proposal-only" and (
        (row.classification, row.disposition) != ("custom", "pending")
        or row.owner_acceptance
        or row.review_by
    ):
        raise Refused(f"{row.id} proposal-only requires a pending custom decision")
    if row.classification == "custom" and row.disposition.startswith("accept"):
        if not (row.owner_acceptance or "").startswith("https://"):
            raise Refused("accepted custom mechanism requires an owner decision link")
        if not row.review_by:
            raise Refused(f"{row.id} requires a review date")


def declared_ids(body: str) -> set[str]:
    visible = re.sub(r"<!--.*?(?:-->|$)", "", body, flags=re.DOTALL)
    lines = [
        line.strip() for line in visible.splitlines() if line.startswith("Mechanisms:")
    ]
    if len(lines) != 1:
        raise Refused("declare exactly one Mechanisms: line in the PR body")
    impact = lines[0].removeprefix("Mechanisms:").strip()
    if re.fullmatch(r"none\s+[—-]\s+\S.*", impact):
        return set()
    names = [name.strip() for name in impact.split(",")]
    if len(set(names)) != len(names):
        raise Refused("duplicate mechanism ID in declaration")
    return set(names)


def require_inventory_changes(declared: set[str], base: Rows, head: Rows) -> None:
    if removed := base.keys() - head.keys():
        raise Refused(f"retain removed inventory rows: {', '.join(sorted(removed))}")
    changed = {name for name, row in head.items() if base.get(name) != row}
    if omitted := changed - declared:
        raise Refused(f"declare changed inventory rows: {', '.join(sorted(omitted))}")


def require_disposition(
    row: Mechanism, previous: Mechanism | None, today: date
) -> None:
    if row.scope in {"retired", "proposal-only"}:
        return
    promoted = previous is not None and previous.scope == "proposal-only"
    if row.disposition == "pending" and not promoted:
        raise Refused(f"{row.id} needs a disposition before merge")
    if (promoted or row.classification == "custom") and (
        row.classification != "custom"
        or not row.disposition.startswith("accept")
        or date.fromisoformat(row.review_by) < today
    ):
        raise Refused(f"{row.id} needs current scoped owner acceptance before merge")


@dataclass(frozen=True, slots=True)
class Inventory:
    """Parse one register and evaluate declarations independently of release expiry."""

    rows: Rows

    @classmethod
    def parse(cls, text: str) -> Inventory:
        """Reject ambiguous records before comparing revisions."""
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        try:
            if next(reader, None) != list(COLUMNS.values()):
                raise Refused("unexpected deployment inventory columns")
            records = [parse_row(values) for values in reader if values]
        except csv.Error as exc:
            raise Refused("invalid deployment inventory CSV") from exc
        indexed = {row.id: row for row in records}
        if not indexed or len(indexed) != len(records):
            raise Refused("inventory must contain unique mechanism IDs")
        return cls(MappingProxyType(indexed))

    def verify(self, body: str, today: date, *, base: Inventory) -> None:
        """Require complete declarations and current decisions for the affected IDs."""
        declared = declared_ids(body)
        require_inventory_changes(declared, base.rows, self.rows)
        for name in sorted(declared):
            row = self.rows.get(name)
            if row is None:
                raise Refused("declare inventory IDs or 'none — <specific reason>'")
            require_disposition(row, base.rows.get(name), today)

    def check_scope(self, scope: str, today: date) -> None:
        """Reject expired exceptions without granting release authority."""
        selected = {name.strip() for name in scope.split(",")}
        if unknown := selected - self.rows.keys():
            raise Refused("unknown release mechanisms: " + ", ".join(sorted(unknown)))
        if overdue := sorted(
            name for name in selected if self.rows[name].expired(today)
        ):
            raise Refused("expired release exceptions: " + ", ".join(overdue))
