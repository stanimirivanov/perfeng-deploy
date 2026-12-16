"""Prove publication stops on missing link or revision-specific recovery evidence."""

import os
from pathlib import Path
import subprocess
import pytest
from handoff.installer import Route
from installer.book import audit, BASE
from installer.publication import github, maintenance, recovery, verify_links

BOOK = Path("docs/installer-runbook.md").read_text()
DIGEST = "sha256:" + "b" * 64
REHEARSED = BOOK.replace(
    "Supported workload-access",
    f"Rehearsed [evidence]({BASE}70#issuecomment-99) {DIGEST}",
)
REPORT = '<testsuite><testcase classname="fixture" name="resume"><properties><property name="adapter" value="journaled"/><property name="revision" value="head"/></properties></testcase></testsuite>'
WRITE = Route("journaled", "write", (), ("fixture::resume",))


def test_recovery_join():
    recovery([WRITE], REPORT, "head")
    recovery([Route.parse(["preflight", "/session"])], "<testsuite/>", "head")
    for route in (
        Route("unjournaled", "write", ()),
        Route("other", "write", (), WRITE.recovery),
    ):
        with pytest.raises(ValueError):
            recovery([route], REPORT, "head")


@pytest.mark.parametrize(
    "change", ["<skipped/>", "<failure/>", "<error/>", "missing", "stale"]
)
def test_failed_recovery(change):
    report = REPORT.replace("</testcase>", change + "</testcase>")
    if change == "missing":
        report = "<testsuite/>"
    with pytest.raises(ValueError):
        recovery([WRITE], report, "other" if change == "stale" else "head")


def evidence(path):
    if path == "comments/99":
        return {
            "html_url": BASE + "70#issuecomment-99",
            "author_association": "OWNER",
            "body": f"Sanitized rehearsal\nStage: access\nDescriptor: {DIGEST}\nResult: passed",
        }
    return {"state": "open", "html_url": BASE + path}


def test_planned_and_rehearsed():
    verify_links(audit(REHEARSED)[1], evidence)


@pytest.mark.parametrize(
    "fault",
    [
        "closed",
        "missing",
        "inaccessible",
        "pr",
        "wrong digest",
        "private",
        "wrong stage",
        "wrong issue",
    ],
)
def test_bad_link(fault):
    def fetch(path):
        result = evidence(path)
        if fault == "inaccessible":
            raise PermissionError
        if fault == "missing":
            return {}
        result.update(
            {"closed": {"state": "closed"}, "pr": {"pull_request": {}}}.get(fault, {})
        )
        if "body" in result:
            if fault == "wrong issue":
                result["html_url"] = BASE + "71#issuecomment-99"
            elif fault == "wrong digest":
                result["body"] = result["body"].replace(DIGEST, "other")
            elif fault == "wrong stage":
                result["body"] = result["body"].replace("access", "other")
            elif fault == "private":
                result["body"] += "\nextra"
        return result

    with pytest.raises((ValueError, PermissionError)):
        verify_links(audit(REHEARSED)[1], fetch)


def test_same_pr():
    changed = ["src/handoff/installer/_cli.py"]
    with pytest.raises(ValueError):
        maintenance(changed)
    maintenance([*changed, "docs/installer-runbook.md"])


def test_publish_book():
    routes, links = audit(BOOK)
    if "BOOK_REPORT" not in os.environ:
        return
    recovery(
        routes, Path(os.environ["BOOK_REPORT"]).read_bytes(), os.environ["GITHUB_SHA"]
    )
    if base := os.environ.get("BOOK_BASE"):
        changes = subprocess.check_output(
            ["git", "diff", "--name-only", f"{base}...HEAD"], text=True, timeout=30
        )
        maintenance(changes.splitlines())
    verify_links(links, github)
