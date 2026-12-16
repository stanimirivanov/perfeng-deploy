"""Common released requirement and non-secret refusal diagnostics."""

from handoff.checkout_access import (
    Document as Document,
    Hold as Hold,
    enrolled as enrolled,
    need as need,
)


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
