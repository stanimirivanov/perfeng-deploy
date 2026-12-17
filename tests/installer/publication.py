"""Join the published operator book to read-only GitHub and clean-wheel evidence."""

import json
import subprocess
from defusedxml import ElementTree

from installer.book import BASE


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def recovery(routes, xml, revision):
    report = ElementTree.fromstring(xml)
    for route in routes:
        if route.effect == "read":
            continue
        require(
            route.recovery and revision,
            f"{route.operation}: missing recovery case or revision",
        )
        for case in route.recovery:
            matches = [
                t
                for t in report.iter("testcase")
                if f"{t.get('classname')}::{t.get('name')}" == case
            ]
            require(len(matches) == 1, f"{case}: missing or duplicate recovery result")
            test = matches[0]
            props = [
                (p.get("name"), p.get("value"))
                for p in test.findall("properties/property")
            ]
            require(
                all(
                    child.tag in {"properties", "system-out", "system-err"}
                    for child in test
                )
                and props.count(("adapter", route.operation)) == 1
                and props.count(("revision", revision)) == 1,
                f"{case}: recovery did not pass for this adapter and revision",
            )


def github(path):
    result = subprocess.run(
        ["gh", "api", "repos/stanimirivanov/perfeng-deploy/issues/" + path],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return json.loads(result.stdout)


def verify_links(links, fetch):
    for link in links:
        issue = fetch(str(link.issue))
        url = BASE + str(link.issue)
        require(
            issue.get("html_url") == url and "pull_request" not in issue,
            "missing owning issue",
        )
        if not link.comment:
            require(issue.get("state") == "open", f"{url} is not open")
            continue
        comment = fetch(f"comments/{link.comment}")
        require(
            comment.get("html_url") == f"{url}#issuecomment-{link.comment}"
            and comment.get("author_association") in {"OWNER", "MEMBER", "COLLABORATOR"}
            and comment.get("body", "").splitlines()
            == [
                "Sanitized rehearsal",
                f"Stage: {link.stage}",
                f"Descriptor: {link.digest}",
                "Result: passed",
            ],
            "missing or mismatched sanitized evidence",
        )


def maintenance(paths):
    if any(
        p.startswith(("src/handoff/installer/", "docs/installer-procedure.md"))
        for p in paths
    ):
        require(
            "docs/installer-runbook.md" in paths,
            "update the shipped installer book in the same PR",
        )
