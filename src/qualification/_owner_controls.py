"""Verify the independently authorized tenant B controls from public Actions metadata."""

from collections.abc import Callable
import datetime
from datetime import UTC, timedelta
from http.client import HTTPException
import json
import re
import time
from typing import TypeGuard
from urllib.parse import urlencode

from ._acquisition_transport import MAX_ACTIONS_RESPONSE, Refused

B = {
    "stanimirivanov/registry-qualification-b/argo": "sha256:cd7f03b4a9121af4acc11085c45e9208f62d25e0eeb96578a9c7149bf85552bb",
    "stanimirivanov/registry-qualification-b/releases": "sha256:5fce32bc728623af4ac1f1bf575101a587300c115ba8f371145a48b1ce06538b",
}

OWNER_REPOSITORY = "stanimirivanov/k8s-infrastructure"
OWNER_REPOSITORY_ID = 1373620925
OWNER_WORKFLOW_ID = 445728614
OWNER_WORKFLOW_PATH = ".github/workflows/tenant-b-controls.yml"
OWNER_VERIFY_STEP = "Verify private manifest and marker by digest"
MAX_ACTIONS_RECORDS = 10
CONTROL_POLLS = 21
CONTROL_POLL_INTERVAL = 15
PENDING_RUN_STATUS = {"queued", "requested", "waiting", "pending", "in_progress"}
type ActionsGet = Callable[[str], tuple[int, bytes]]
type _Record = dict[str, object]


def _records(value: object) -> TypeGuard[list[_Record]]:
    return isinstance(value, list) and all(isinstance(item, dict) for item in value)


def _actions_records(get: ActionsGet, path: str, key: str) -> list[_Record]:
    try:
        status, data = get(path)
    except (HTTPException, OSError):
        raise Refused("Infrastructure Actions metadata unavailable") from None
    if status != 200:
        raise Refused(f"Infrastructure Actions metadata returned HTTP {status}")
    if len(data) > MAX_ACTIONS_RESPONSE:
        raise Refused("Infrastructure Actions response exceeds limit")
    try:
        response = json.loads(data)
    except (RecursionError, ValueError):
        raise Refused("invalid Infrastructure Actions metadata") from None
    if isinstance(response, dict):
        records, count = response.get(key), response.get("total_count")
        if (
            _records(records)
            and type(count) is int
            and len(records) == count <= MAX_ACTIONS_RECORDS
        ):
            return records
    raise Refused("invalid or incomplete Infrastructure Actions metadata")


def _owner_matches(repository: object) -> bool:
    return isinstance(repository, dict) and _matches(
        repository, id=OWNER_REPOSITORY_ID, full_name=OWNER_REPOSITORY
    )


def _matches(record: _Record, **fields: object) -> bool:
    for key, expected in fields.items():
        actual = record.get(key)
        if type(actual) is not type(expected) or actual != expected:
            return False
    return True


def _current_creation_time(created: object, since: datetime.datetime) -> bool:
    if not isinstance(created, str):
        return False
    try:
        parsed = datetime.datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=UTC
        )
    except ValueError:
        return False
    return parsed >= since and parsed.strftime("%Y-%m-%dT%H:%M:%SZ") == created


def _owner_run_id(run: _Record, revision: str, since: datetime.datetime) -> int:
    run_id = run.get("id")
    if not (
        type(run_id) is int
        and 0 < run_id < 10**20
        and _current_creation_time(run.get("created_at"), since)
        and _owner_matches(run.get("repository"))
        and _owner_matches(run.get("head_repository"))
        and _matches(
            run,
            workflow_id=OWNER_WORKFLOW_ID,
            path=OWNER_WORKFLOW_PATH,
            event="workflow_dispatch",
            head_branch="main",
            head_sha=revision,
            run_attempt=1,
        )
    ):
        raise Refused("Infrastructure control run identity did not match")
    return run_id


def _verify_owner_jobs(get: ActionsGet, base: str, run_id: int, revision: str) -> None:
    jobs = _actions_records(
        get,
        f"{base}/runs/{run_id}/attempts/1/jobs?per_page={MAX_ACTIONS_RECORDS}",
        "jobs",
    )
    for package, digest in B.items():
        kind = package.rsplit("/", 1)[-1]
        name = f"readback ({kind}, {digest})"
        matching = [job for job in jobs if job.get("name") == name]
        if len(matching) != 1 or not _matches(
            matching[0],
            run_id=run_id,
            run_attempt=1,
            head_sha=revision,
            head_branch="main",
            status="completed",
            conclusion="success",
        ):
            raise Refused(
                f"no successful Infrastructure readback job for tenant B {kind}"
            )
        steps = matching[0].get("steps")
        if not _records(steps):
            raise Refused("invalid Infrastructure readback steps")
        verified = [step for step in steps if step.get("name") == OWNER_VERIFY_STEP]
        if len(verified) != 1 or not _matches(
            verified[0], status="completed", conclusion="success"
        ):
            raise Refused(
                f"no successful Infrastructure digest verification for tenant B {kind}"
            )


def verify_owner_controls(
    get: ActionsGet, revision: str, disposable: str, note: Callable[[str], None]
) -> None:
    """Require this rehearsal's successful owner run and exact-digest jobs."""
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise Refused("no reviewed Infrastructure revision configured")
    note(f"tenant B: waiting for Infrastructure control run {disposable}")
    # Actions run creation times have whole-second precision.
    since = datetime.datetime.now(UTC).replace(microsecond=0) + timedelta(seconds=1)
    base = f"/repos/{OWNER_REPOSITORY}/actions"
    query = urlencode(
        {
            "branch": "main",
            "event": "workflow_dispatch",
            "head_sha": revision,
            "created": ">=" + since.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "per_page": MAX_ACTIONS_RECORDS,
        }
    )
    path = f"{base}/workflows/{OWNER_WORKFLOW_ID}/runs?{query}"
    for poll in range(CONTROL_POLLS):
        if poll:
            time.sleep(CONTROL_POLL_INTERVAL)
        runs = _actions_records(get, path, "workflow_runs")
        matching = [run for run in runs if run.get("display_title") == disposable]
        if len(matching) > 1:
            raise Refused("ambiguous Infrastructure control runs")
        if not matching:
            continue
        run = matching[0]
        run_id = _owner_run_id(run, revision, since)
        if _matches(run, status="completed", conclusion="success"):
            break
        status = run.get("status")
        if not isinstance(status, str) or status not in PENDING_RUN_STATUS:
            raise Refused("Infrastructure control run did not succeed")
    else:
        raise Refused("no successful Infrastructure control run before the wait ended")
    _verify_owner_jobs(get, base, run_id, revision)
    note(f"tenant B: authorized digest reads verified in Infrastructure run {run_id}")
