"""Publish allowlisted observations from the wheel job, never its raw JUnit log."""

from collections import defaultdict
import re

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from installer.book import STAGES
from installer.journey import DESCRIPTOR, TARGET, validate
from installer.publication import require

WHEEL = "tests.test_installer_wheel"
FOUNDATIONS = "tests.inputs.test_foundations"


def passed(report, suite, name, revision):
    """Reject missing, repeated, failed, skipped or stale cases."""
    cases = [
        case
        for case in report.iter("testcase")
        if (case.get("classname"), case.get("name")) == (suite, name)
    ]
    require(len(cases) == 1, f"{name} missing or duplicated")
    case = cases[0]
    require(
        all(child.tag in {"properties", "system-out", "system-err"} for child in case),
        f"{name} did not pass",
    )
    fields = defaultdict(list)
    for prop in case.findall("properties/property"):
        fields[prop.get("name")].append(prop.get("value"))
    require(fields["revision"] == [revision], f"{name} stale revision")
    return fields


def count(value):
    require(
        isinstance(value, str) and re.fullmatch("[0-9]{1,9}", value),
        "invalid observation",
    )
    return int(value)


def metric(fields, name):
    require(len(fields[name]) == 1, f"missing or duplicate {name}")
    return count(fields[name][0])


def continuous(fields, digests):
    validate(fields["invocation"])
    for key, expected in {
        **digests,
        "descriptor": DESCRIPTOR,
        "target": TARGET,
        "adapter": "acquire-approved",
        "receipt_loss": "refused",
    }.items():
        require(fields[key] == [expected], f"unexpected {key}")
    times = [count(value) for value in fields["elapsed_ms"]]
    require(len(times) == len(fields["invocation"]), "incomplete measurements")
    requests = metric(fields, "registry_gets")
    reads = metric(fields, "host_reads")
    unauthorized = metric(fields, "unauthorized")
    reservations = metric(fields, "reservations")
    receipts = metric(fields, "receipts")
    require(requests == 24 and reads == 11, "missing registry or host observations")
    require(
        unauthorized == reservations == 0 and receipts == 1,
        "unexpected write or replay",
    )
    return {
        "invocations": fields["invocation"],
        "registry_gets": requests,
        "host_reads": reads,
        "unauthorized_requests": unauthorized,
        "reservations": reservations,
        "local_receipts": receipts,
        "duplicate_effects": receipts - 1,
        "withheld_receipt": "vacancy refused",
    }, times


def isolated(report, revision, command):
    fields = passed(report, FOUNDATIONS, f"test_resume[{command}-selection]", revision)
    require(
        fields["adapter"] == [command]
        and fields["project_phase"] == ["foundations"]
        and fields["recovery"] == ["already complete"],
        "unexpected foundation fixture",
    )
    requests = metric(fields, "patch_requests")
    effects = metric(fields, "simulated_effects")
    refused = {
        key: metric(fields, key)
        for key in ("root_patches", "replacement_patches", "drift_patches")
    }
    require(not any(refused.values()), "unauthorized foundation PATCH")
    require(requests == effects == 1, "missing or repeated foundation sync")
    return {
        "phase": "foundations",
        **refused,
        "patch_requests": requests,
        "simulated_effects": effects,
        "recovery": "already complete",
    }


def evidence(xml, revision, digests):
    """Compare two sessions without copying untrusted diagnostics into the summary."""
    report = ElementTree.fromstring(xml)
    require(
        all(
            report.find(f".//{tag}") is None for tag in ("skipped", "failure", "error")
        ),
        "wheel checks incomplete",
    )
    runs = [
        continuous(passed(report, WHEEL, name, revision), digests)
        for name in ("test_clean_wheel_book", "test_repeat_clean_wheel_book")
    ]
    first, repeat = runs
    require(first[0] == repeat[0], "clean sessions disagree")
    require(re.fullmatch("[a-f0-9]{40}", revision), "expected Git revision")
    return {
        "revision": revision,
        "artifact_sha256": digests,
        "descriptor": DESCRIPTOR,
        "selected_target": TARGET,
        "enrolled_target_uid": None,
        "baseline": "passed",
        "installation": "incomplete",
        "continuous_per_session": first[0],
        "handoffs": [
            ["verify-installer", "verified installer files", "setup"],
            ["venv", "dependencies", "wheel", "installed launcher"],
            ["acquire-approved", "receipt", "reopen", "vacancy"],
            ["vacancy", "image-reader", "stopped before private registry access"],
        ],
        "elapsed_ms_by_invocation": [times for _, times in runs],
        "last_durable_result": "verified acquisition receipt reopened unchanged",
        "last_success": "vacancy",
        "first_gap": {
            "operation": "image-reader",
            "kind": "fixture limitation",
            "reason": "missing retained migration member",
            "owner": "Deploy",
            "next_action": "Use a representative approved fixture under #257",
        },
        "unreached": list(STAGES)[list(STAGES).index("reader") + 1 :],
        "controls_outside_continuous_path": [
            "installer member substitutions and missing, altered, expired or mismatched approval",
            "matching installer re-acquisition",
            "missing or incompatible host tools and SOPS selection",
            "withheld receipt",
            "missing reader enrollment",
            "occupied port",
            "unenrolled live-writer and cold-worker checks",
            "invalid arguments",
        ],
        "simulations": [
            "prior Operations provisioning and independent selection with fixture evidence",
            "signed fixture and historical package names",
            "loopback registry",
            "host tools and vacancy port",
            "synthetic reader enrollment",
        ],
        "operator_interventions": None,
        "owner_wait_ms": None,
        "pending": [
            "#12 real Operations selection and custody",
            "#8 storage authority",
            "#120 native admission",
            "#121 owner decision",
            "#73 independent acceptance",
        ],
        "isolated_foundations": {
            name: isolated(report, revision, name)
            for name in ("sync-postgres", "sync-seaweedfs")
        },
    }


def summary(result):
    run = result["continuous_per_session"]
    gap = result["first_gap"]
    commands = " → ".join(run["invocations"])
    patches = ", ".join(
        f"{name} {case['patch_requests']} PATCH / {case['simulated_effects']} effect"
        for name, case in result["isolated_foundations"].items()
    )
    return (
        "### Offline baseline passed · installation incomplete\n\n"
        f"`{commands}`\n\n"
        "Two empty sessions reached **vacancy** using the reopened acquisition receipt. "
        f"Each recorded {run['registry_gets']} registry GETs, {run['host_reads']} host reads, "
        f"{run['unauthorized_requests']} unauthorized requests and {run['duplicate_effects']} duplicate effects. "
        "Withholding the receipt stopped vacancy.\n\n"
        f"**{gap['operation']}** stopped at a {gap['kind']} ({gap['reason']}). "
        f"{gap['owner']} · {gap['next_action']}. Later stages remain unreached.\n\n"
        "Isolated foundation simulations refused root phase, replaced UID and project drift "
        f"without a PATCH. With approval, {patches}. Both recovered without replay. "
        "These do not extend the journey. Human effort and owner waits are unknown. "
        "Independent acceptance remains pending. See the offline journey JSON for timings and scope.\n"
    )


def failed_progress(xml, revision):
    """Report only independently checked milestones, never error text or raw values."""
    result = {
        "baseline": "failed",
        "installation": "unproven",
        "verified_by_session": [],
    }
    try:
        report = ElementTree.fromstring(xml)
    except (ElementTree.ParseError, DefusedXmlException):
        return result
    milestones = ["setup", "receipt reopened", "vacancy"]
    for name in ("test_clean_wheel_book", "test_repeat_clean_wheel_book"):
        cases = [
            case
            for case in report.iter("testcase")
            if case.get("classname") == WHEEL and case.get("name") == name
        ]
        last = "unknown"
        if len(cases) == 1:
            props = cases[0].findall("properties/property")
            revisions = [p.get("value") for p in props if p.get("name") == "revision"]
            seen = [p.get("value") for p in props if p.get("name") == "verified"]
            if revisions == [revision] and seen and seen == milestones[: len(seen)]:
                last = seen[-1]
        result["verified_by_session"].append(last)
    return result
