"""Signed evidence for the retained migration Job with no retries."""

import pytest
from handoff.installer.migration import verify_observation
from migration_ledger_model import AttributionRefused

from .evidence import check_recorded_rows, recorded_rows
from .migration_capture import signed_capture


@pytest.mark.parametrize("count", [1, -1, False, 0.0, "0", None])
def test_job_failed_pod_count(tmp_path, count):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"]["failed"] = count
    with pytest.raises(ValueError, match=r"status\.failed.*integer zero"):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match=r"status\.failed"):
        recorded_rows(enrollment, preview, job, result)


@pytest.mark.parametrize(
    "pending",
    [
        None,
        [],
        {"failed": ["failed-pod"]},
        {"succeeded": ["another-pod"]},
        {"failed": [], "succeeded": ["another-pod"]},
        {"failed": None},
        {"succeeded": {}},
        {"failed": ""},
        {"unknown": []},
    ],
)
def test_job_uncounted_terminated_pods(tmp_path, pending):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"]["uncountedTerminatedPods"] = pending
    with pytest.raises(ValueError, match="uncountedTerminatedPods"):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match="uncountedTerminatedPods"):
        recorded_rows(enrollment, preview, job, result)


@pytest.mark.parametrize(
    "pending", [{}, {"failed": []}, {"succeeded": []}, {"failed": [], "succeeded": []}]
)
def test_job_settled_pod_counts(tmp_path, pending):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"].update(failed=0, uncountedTerminatedPods=pending)
    assert verify_observation(enrollment, preview, job, path) == result
    check_recorded_rows(enrollment, preview, job, result)


@pytest.mark.parametrize("kind", ["failed", "succeeded"])
def test_job_pending_uid_with_zero_failures(tmp_path, kind):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"].update(
        failed=0, uncountedTerminatedPods={kind: [result["pod"]["uid"]]}
    )
    with pytest.raises(ValueError, match="uncountedTerminatedPods"):
        verify_observation(enrollment, preview, job, path)
    with pytest.raises(AttributionRefused, match="uncountedTerminatedPods"):
        recorded_rows(enrollment, preview, job, result)


def test_shared_job_recordings(tmp_path):
    """Check the same inputs against both independent signed-evidence consumers."""
    from preparation.job_cases import FAULTS, SETTLED

    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    original = job["status"]
    for fault in FAULTS:
        job["status"] = dict(original, **fault.change)
        with pytest.raises(ValueError) as refused:
            verify_observation(enrollment, preview, job, path)
        assert fault.observation_reason in str(refused.value)
        with pytest.raises(AttributionRefused) as independent:
            recorded_rows(enrollment, preview, job, result)
        assert fault.attribution_reason in str(independent.value)
    for fields in ({}, SETTLED):
        job["status"] = dict(original, **fields)
        assert verify_observation(enrollment, preview, job, path) == result
        check_recorded_rows(enrollment, preview, job, result)
