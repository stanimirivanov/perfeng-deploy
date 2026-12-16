"""Review the canonical register and its dated decisions through the public interface."""

import csv
from datetime import date
import io
from pathlib import Path
import subprocess

import pytest

from handoff.errors import Refused
from qualification.review import Inventory, review_report

ROOT = Path(__file__).resolve().parents[2]
TABLE = "docs/deployment-mechanisms.csv"
PIN = "2cd6f911d9995e5904667abd901a44fdf34b74b9"
TODAY = date(2026, 12, 16)


@pytest.fixture
def pinned():
    return subprocess.check_output(
        ["git", "show", f"{PIN}:{TABLE}"], cwd=ROOT, text=True, timeout=10
    )


def register(**values):
    columns = (ROOT / TABLE).read_text().splitlines()[0].split(",")
    row = dict.fromkeys(columns, "example")
    row.update(
        {
            "class": "custom",
            "scope": "candidate",
            "disposition": "pending",
            "owner_acceptance": "",
            "review_by": "",
        }
    )
    row.update(values)
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=columns)
    writer.writeheader()
    writer.writerow(row)
    return Inventory.parse(stream.getvalue())


def test_inventory():
    Inventory.parse((ROOT / TABLE).read_text())


def test_review_summary(pinned):
    rows = Inventory.parse(pinned)
    report = review_report(rows, rows, set(), TODAY)
    assert "56 mechanisms" in report and "8 pending" in report
    assert "1 conditional" in report
    assert "checkout-signing-authority (Operations) due 2027-01-09" in report
    assert report.index("### Preflight") < report.index("### Root create")
    assert "<details>" in report
    assert "proposal-only | pending | excluded" in report
    assert "shipped | pending | unverified" in report
    reduced = Inventory.parse("\n".join(pinned.splitlines()[:-1]))
    assert "55 mechanisms" in review_report(rows, reduced, set(), TODAY)
    assert "Deleted IDs" in review_report(rows, reduced, set(), TODAY)
    assert "new" in review_report(reduced, rows, set(), TODAY)


def test_expiry_and_stale_report(pinned):
    rows = Inventory.parse(pinned)
    name = "checkout-signing-authority"
    due, later = date(2027, 1, 9), date(2027, 1, 10)
    before = review_report(rows, rows, set(), due)
    after = review_report(
        rows,
        rows,
        {".github/workflows/publish.yml", "release/preparation/example"},
        later,
    )
    assert before != after and "expired 2027-01-09" in after
    assert "Source matches for human review: checkout-signing-authority" in after
    assert "preparation-pod-security-context (release/preparation/)" in after
    rows.verify("Mechanisms: none — editorial", later, base=rows)
    rows.check_scope(name, due)
    rows.check_scope("checkout-root-create", later)
    with pytest.raises(Refused, match="expired.*checkout-signing-authority"):
        rows.check_scope(name, later)
    with pytest.raises(Refused, match="unknown"):
        rows.check_scope("unregistered", later)


def test_reject_duplicate_and_deleted_ids(pinned):
    rows = Inventory.parse(pinned)
    with pytest.raises(Refused, match="duplicate"):
        rows.verify("Mechanisms: changed, changed", TODAY, base=rows)
    with pytest.raises(Refused, match="retain removed"):
        register().verify("Mechanisms: none — editorial", TODAY, base=rows)
    with pytest.raises(Refused, match="unique"):
        Inventory.parse(pinned + pinned.splitlines()[1] + "\n")


@pytest.mark.parametrize(
    "values,reason",
    [
        ({"owner": ""}, "missing"),
        ({"id": "BAD"}, "invalid inventory ID"),
        ({"class": "unknown"}, "classification"),
        ({"scope": "unknown"}, "scope"),
        ({"scope": "proposal-only", "review_by": "2027-01-01"}, "proposal-only"),
        (
            {"disposition": "accept", "owner_acceptance": "https://example.org"},
            "review date",
        ),
        ({"disposition": "accept", "review_by": "bad"}, "valid review date"),
    ],
)
def test_malformed_row(values, reason):
    with pytest.raises(Refused, match=reason):
        register(**values)


def test_malformed_csv(pinned):
    with pytest.raises(Refused, match="columns"):
        Inventory.parse("wrong")
    with pytest.raises(Refused, match="invalid deployment inventory CSV"):
        Inventory.parse(pinned + '"unclosed')


def test_incomplete_or_expired_custom_exception():
    with pytest.raises(Refused, match="owner decision"):
        register(disposition="accept-with-conditions")
    rows = register(
        disposition="accept-with-conditions",
        owner_acceptance="https://example.org/decision",
        review_by="2027-01-15",
    )
    rows.verify("Mechanisms: example", date(2027, 1, 15), base=rows)
    with pytest.raises(Refused, match="current scoped owner acceptance"):
        rows.verify("Mechanisms: example", date(2027, 1, 16), base=rows)


def test_pull_request_declarations():
    rows = register(**{"class": "standard", "disposition": "accept"})
    for body in ("Mechanisms: example", "Mechanisms: none — documentation"):
        rows.verify(body, TODAY, base=rows)
    for body in (
        "",
        "Mechanisms:",
        "Mechanisms: none —",
        "Mechanisms: unknown",
        "<!-- Mechanisms: example -->",
        "Mechanisms: example\nMechanisms: example",
    ):
        with pytest.raises(Refused):
            rows.verify(body, TODAY, base=rows)
    with pytest.raises(Refused, match="needs a disposition"):
        register().verify("Mechanisms: example", TODAY, base=rows)


def test_pending_custom_proposal_cannot_be_promoted_without_acceptance():
    proposal = register(scope="proposal-only")
    proposal.verify("Mechanisms: example", TODAY, base=proposal)
    for head in (
        register(scope="shipped"),
        register(**{"class": "standard", "disposition": "accept"}),
    ):
        with pytest.raises(Refused, match="owner acceptance"):
            head.verify("Mechanisms: example", TODAY, base=proposal)
