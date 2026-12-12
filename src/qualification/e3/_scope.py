"""Common released requirement and non-secret refusal diagnostics."""

from typing import Any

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
