"""Recorded status changes and independent expectations at each Job consumer."""

from typing import NamedTuple


class Fault(NamedTuple):
    change: dict
    preparation_code: str
    observation_reason: str
    attribution_reason: str


COMPLETE = {"type": "Complete", "status": "True"}
UNVERIFIED = "no verified successful completion"
SETTLED = {
    "active": 0,
    "failed": 0,
    "terminating": 0,
    "uncountedTerminatedPods": {"succeeded": [], "failed": []},
}

# The observation command always retains its migration hold. Check why it stopped.
FAULTS = [
    Fault(
        dict(conditions=[], succeeded=0, active=1),
        "job-pending",
        UNVERIFIED,
        "succeeded",
    ),
    Fault(
        dict(conditions=[dict(type="Failed", status="True")], succeeded=0, failed=1),
        "job-failed",
        "Job failed",
        "succeeded",
    ),
    Fault(dict(succeeded=True), "job-invalid", UNVERIFIED, "succeeded"),
    Fault(dict(succeeded=1.0), "job-invalid", UNVERIFIED, "succeeded"),
    Fault(dict(succeeded="1"), "job-invalid", UNVERIFIED, "succeeded"),
    Fault(dict(conditions={}), "job-invalid", UNVERIFIED, "condition"),
    Fault(dict(conditions=[None]), "job-invalid", UNVERIFIED, "condition"),
    *[
        Fault(
            dict(conditions=[COMPLETE, extra]), "job-invalid", UNVERIFIED, "condition"
        )
        for extra in (
            COMPLETE,
            dict(type="Complete", status="False"),
            dict(type="FailureTarget", status="True"),
            dict(type="Failed", status="Unknown"),
            dict(type="Suspended", status="True"),
            dict(type="SuccessCriteriaMet", status="False"),
            dict(type="Failed", status=False),
            dict(type="Failed ", status="True"),
        )
    ],
    *[
        Fault({field: value}, "job-invalid", f"status.{field}", f"status.{field}")
        for field in ("active", "terminating", "failed")
        for value in (1, False, 0.0, None)
    ],
    *[
        Fault(
            dict(uncountedTerminatedPods=value),
            "job-invalid",
            "status.uncountedTerminatedPods",
            "uncountedTerminatedPods",
        )
        for value in (
            {"failed": ["private-pod"]},
            {"succeeded": ["private-pod"]},
            {"failed": None},
            {"unexpected": []},
            [],
        )
    ],
]
