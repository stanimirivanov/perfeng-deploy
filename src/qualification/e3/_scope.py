"""Common released requirement and non-secret refusal diagnostics."""

from pathlib import Path
import re
from typing import Any

from handoff.canonical_json import parse_json

Document = dict[str, Any]


def need(condition: object, diagnostic: str) -> None:
    """Hold when a trusted precondition cannot be established."""
    if not condition:
        raise Hold(diagnostic)


class Hold(ValueError):
    """No effect or signing template may be produced."""


def server_scope(report: Document, row: Document) -> dict[str, str]:
    """Bind the owner action to the one selected foundation Secret key."""
    req = row["requirement"]
    need(
        len(req["keys"]) == 1 and not req["wholeObject"] and not req["optional"],
        "unexpected server key coverage",
    )
    return dict(
        descriptor=report["descriptor"],
        targetUid=report["targetUid"],
        requirementDigest=row["requirementDigest"],
        namespace=req["namespace"],
        secretName=req["name"],
        secretKey=req["keys"][0],
    )


REPORT_NS = "perf-generators"
REPORT_NAME = "perfeng-s3-uploader-auth"
REPORT_KEYS = ("access-key", "secret-key")


def server_row(req: Document) -> bool:
    """Identify the existing SeaweedFS server requirement."""
    return (
        req["kind"] == "Secret"
        and req["stage"] == "foundations"
        and req["role"] == "Storage and Operations"
        and any(
            c["name"] == "seaweedfs" and c["kind"] == "StatefulSet"
            for c in req["consumers"]
        )
    )


def reporting_row(req: Document) -> bool:
    """Accept the pinned shared credential only for the three reviewed runtime Jobs."""
    return (
        req["stage"] == "run"
        and req["namespace"] == REPORT_NS
        and req["kind"] == "Secret"
        and req["name"] == REPORT_NAME
        and req["role"] == "Storage and Operations"
        and req["keys"] == list(REPORT_KEYS)
        and not req["wholeObject"]
        and not req["optional"]
        and {(c["kind"], c["name"], c["namespace"]) for c in req["consumers"]}
        == {
            ("Job", "registry-" + n + "-", REPORT_NS)
            for n in ("analysis", "checkout", "reporting")
        }
    )


def reporting_scope(report: Document, row: Document) -> dict[str, str]:
    need(
        report["stage"] == "run" and reporting_row(row["requirement"]),
        "foreign reporting requirement",
    )
    return dict(
        descriptor=report["descriptor"],
        targetUid=report["targetUid"],
        requirementDigest=row["requirementDigest"],
        namespace=REPORT_NS,
        secretName=REPORT_NAME,
        secretKeys=",".join(REPORT_KEYS),
    )


def enrolled(enrollment: Path, reg: Document) -> Document:
    """Resolve the independent Infrastructure registration by the Deploy target UID."""
    uid = reg["kubeSystemUid"]
    need(
        re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid),
        "invalid enrolled UID",
    )
    record = parse_json((enrollment / "first-create" / (uid + ".json")).read_bytes())
    cluster = record["clusterName"]
    need(
        re.fullmatch(r"perfeng-[a-z0-9-]+-disposable", cluster),
        "expected disposable checkout",
    )
    need(
        record["target"] == "perfeng/" + cluster.removeprefix("perfeng-")
        and record["context"] == reg["context"] == "kind-" + cluster
        and record["kubeSystemUid"] == uid
        and record["qualification"]["consumer"] == "perfeng-checkout",
        "registered checkout identity differs",
    )
    need(
        re.fullmatch(
            r"[a-f0-9]{64}", record["qualification"].get("auditPolicySha256", "")
        ),
        "registered checkout has no reviewed metadata audit",
    )
    return record
