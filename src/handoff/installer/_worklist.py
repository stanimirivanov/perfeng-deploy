"""Translate verified obligations into owner actions without provisioning or signing."""

from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from handoff._root_preview import Doc
from handoff._stage_verifier import StageReview, verify_approved_stage
from handoff._validation import required_text
from handoff.canonical_json import parse_json
from handoff.delivery.checkout import approved_checkout
from ._activation import bind_target
from ._handoff import foundation_graph, verify_observer


def _action(result: Doc, source: str) -> tuple[str, str]:
    status = result["status"]
    if status == "future":
        return "defer", "Recheck at the released delivery stage."
    if status in ("verified", "optional-absent"):
        return "preserve", "Recheck before dispatch. Preserve existing identities."
    if "evidenceScope" in result:
        return (
            "refresh-evidence",
            "Verify the consumer privately and replace only this owner's signed assertion.",
        )
    if not result.get("absent"):
        return (
            "observe-again",
            "Resolve the observation failure before delivery or signing.",
        )
    if source == "controller":
        return (
            "check-controller",
            "Verify the released producer and readiness condition. Never create its output manually.",
        )
    return (
        "owner-delivery",
        "Resolve any prior attempt with the owner before delivery. Never regenerate on uncertain outcome.",
    )


def worklist(session: Path, stage: str) -> Doc:
    """Return one value-free stage plan from the same verifier used by dispatch."""
    enrollment = session / "enrollment"
    binding = parse_json((enrollment / "activation.json").read_bytes())
    descriptor = required_text(binding.get("descriptor"), "approved descriptor")
    checked = approved_checkout(session / "anonymous", descriptor, enrollment)
    with TemporaryDirectory(dir=session) as tmp:
        target = bind_target(session, Path(tmp), binding)
        verify_observer(target, binding)
        graph = (
            foundation_graph(session, checked, target, descriptor)
            if stage == "foundations"
            else {}
        )
        review = StageReview(session / "anonymous", descriptor, enrollment, target)
        report = verify_approved_stage(review, checked, stage, session / "evidence")
    counts: Counter[str] = Counter()
    refresh = []
    for result in report["rows"]:
        row = result["requirement"]
        counts[row["stage"]] += 1
        source = "controller" if "producer" in row else row.get("source", "external")
        action, resume = _action(result, source)
        result.update(source=source, action=action, resume=resume)
        if action == "refresh-evidence":
            refresh.append(result["requirementDigest"])
    return {**report, **graph, "deliveryCounts": dict(counts), "refresh": refresh}
