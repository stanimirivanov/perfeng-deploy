"""Read the controller verdict for one retained, single-attempt batch Job."""

from ._root_preview import Doc
from .errors import Code, Refused


def _conditions(rows: object, reason: str) -> dict[str, str]:
    if not isinstance(rows, list):
        raise Refused(reason, code=Code.JOB_INVALID)
    states: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise Refused(reason, code=Code.JOB_INVALID)
        kind, state = row.get("type"), row.get("status")
        if (
            not isinstance(kind, str)
            or not kind
            or kind != kind.strip()
            or kind in states
            or state not in ("True", "False", "Unknown")
        ):
            raise Refused(reason, code=Code.JOB_INVALID)
        states[kind] = state
    return states


def _check_pods(status: Doc, label: str, *, complete: bool) -> None:
    for field in ("active", "terminating", "failed"):
        count = status.get(field, 0)
        if type(count) is not int or count < 0 or (complete and count != 0):
            raise Refused(
                f"{label} status.{field} must be absent or integer zero at completion",
                code=Code.JOB_INVALID,
            )
    pending = status.get("uncountedTerminatedPods", {})
    if not isinstance(pending, dict) or any(
        kind not in ("succeeded", "failed")
        or not isinstance(uids, list)
        or (complete and uids)
        for kind, uids in pending.items()
    ):
        raise Refused(
            f"{label} status.uncountedTerminatedPods must contain only empty Pod UID lists",
            code=Code.JOB_INVALID,
        )


def completed_status(live: Doc, label: str) -> Doc:
    """Return only coherent success. Independent identity and effect checks stay with callers."""
    status = live.get("status", {})
    reason = f"{label} has no verified successful completion"
    if not isinstance(status, dict):
        raise Refused(reason, code=Code.JOB_INVALID)
    states = _conditions(status.get("conditions", []), reason)
    succeeded = status.get("succeeded", 0)
    if type(succeeded) is not int or succeeded not in (0, 1):
        raise Refused(reason, code=Code.JOB_INVALID)
    complete = states.get("Complete") == "True"
    _check_pods(status, label, complete=complete)
    if not complete:
        if any(states.get(key) == "True" for key in ("Failed", "FailureTarget")):
            raise Refused(f"{label} failed", code=Code.JOB_FAILED)
        raise Refused(f"{reason}, Job has not completed", code=Code.JOB_PENDING)
    if (
        succeeded != 1
        or states.get("SuccessCriteriaMet", "True") != "True"
        or any(
            states.get(key, "False") != "False"
            for key in ("Failed", "FailureTarget", "Suspended")
        )
    ):
        raise Refused(reason, code=Code.JOB_INVALID)
    return status
