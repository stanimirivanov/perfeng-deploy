"""Signed evidence for the retained migration Job with no retries."""

import pytest
from handoff.installer.migration import verify_observation

from .migration_capture import signed_capture


@pytest.mark.parametrize("count", [1, -1, False, 0.0, "0", None])
def test_job_failed_pod_count(tmp_path, count):
    enrollment, preview, job, path, _, _ = signed_capture(tmp_path)
    job["status"]["failed"] = count
    with pytest.raises(ValueError, match=r"status\.failed.*integer zero"):
        verify_observation(enrollment, preview, job, path)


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
    enrollment, preview, job, path, _, _ = signed_capture(tmp_path)
    job["status"]["uncountedTerminatedPods"] = pending
    with pytest.raises(ValueError, match="uncountedTerminatedPods"):
        verify_observation(enrollment, preview, job, path)


@pytest.mark.parametrize(
    "pending", [{}, {"failed": []}, {"succeeded": []}, {"failed": [], "succeeded": []}]
)
def test_job_settled_pod_counts(tmp_path, pending):
    enrollment, preview, job, path, result, _ = signed_capture(tmp_path)
    job["status"].update(failed=0, uncountedTerminatedPods=pending)
    assert verify_observation(enrollment, preview, job, path) == result
