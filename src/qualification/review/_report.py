"""Render one decision view for local preflight and Actions."""

from collections.abc import Iterator
from datetime import date
from ._inventory import COLUMNS, Inventory, Mechanism, Rows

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


def source_hits(rows: Rows, paths: set[str]) -> Iterator[str]:
    for name, row in rows.items():
        for location in row.location.split(" | "):
            path = location.partition("#")[0]
            if path in paths or (
                path.endswith("/") and any(p.startswith(path) for p in paths)
            ):
                yield f"{name} ({location})"


def delta(base: Rows, rows: Rows, paths: set[str]) -> list[str]:
    changed = sorted(name for name, row in rows.items() if row != base.get(name))
    removed = sorted(base.keys() - rows.keys())
    hits = sorted(set(source_hits(base, paths)) | set(source_hits(rows, paths)))
    lines = ["## Mechanism changes", "Changed IDs: " + (", ".join(changed) or "none")]
    if removed:
        lines.append("Deleted IDs (restore as retired): " + ", ".join(removed))
    for name in changed:
        fields = [
            label
            for key, label in COLUMNS.items()
            if name not in base or getattr(rows[name], key) != getattr(base[name], key)
        ]
        row = rows[name]
        detail = ", ".join(fields) if name in base else "new"
        lines.append(
            f"- {name} ({row.owner}, {row.stage}, {row.disposition}) — {detail}. {row.guarantee}"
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


def review_row(row: Mechanism) -> str:
    availability = "unverified"
    if row.scope == "proposal-only":
        availability = {
            "checkout-ci-gateway": "excluded submission · local receipt reads only",
            "checkout-workload-sync-dispatch": "excluded workload dispatch · access review only",
            "storage-writer-tenure": "excluded tenure transfer · spent delivery refuses replay",
        }.get(row.id, "excluded (required)")
    action = row.guarantee.replace("|", "&#124;")
    return f"| {row.id} | {row.owner} | {row.scope} | {row.disposition} | {availability} | {action} |"


def review_report(
    previous: Inventory, current: Inventory, paths: set[str], today: date
) -> str:
    """Generate the stage-ordered register and merge-base delta without granting approval."""
    changes = delta(previous.rows, current.rows, paths)
    return "\n".join(changes) + "\n" + register_report(current, today)


def register_report(current: Inventory, today: date) -> str:
    """Render the dated register independently of a pull request delta."""
    rows = current.rows
    active = [r for r in rows.values() if r.scope != "retired"]
    retired = sorted(rows.keys() - {r.id for r in active})
    pending = [r for r in active if r.disposition == "pending"]
    conditions = sum(r.disposition == "accept-with-conditions" for r in active)
    lines: list[str] = []
    lines.extend(
        [
            "",
            f"## Register on {today} — {len(rows)} mechanisms, {len(pending)} pending, {conditions} conditional",
            "",
            "Register-wide review dates (independent of this PR)",
        ]
    )
    for row in sorted(active, key=lambda r: r.review_by):
        if row.review_by:
            state = "expired" if row.expired(today) else "due"
            lines.append(
                f"- {row.id} ({row.owner}) {state} {row.review_by} — {row.owner_acceptance}"
            )
    lines.extend(["", "### Pending owner decisions"])
    for row in pending:
        lines.append(f"- {row.id} ({row.owner}): {row.rationale} — {row.follow_up}")
    lines.extend(
        [
            "",
            "<details><summary>Operator stages and installed availability</summary>",
            "",
        ]
    )
    stages = {r.stage for r in active}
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
            lines.extend(review_row(r) for r in active if r.stage == stage)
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
