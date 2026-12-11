"""Fixed GHCR fixtures for Infrastructure #226. Dispatch supplies no registry paths."""

import base64
from contextlib import suppress
from datetime import datetime, timezone
import hashlib
from http.client import HTTPException, HTTPSConnection, IncompleteRead
import json
import os
import re
from socket import EAI_AGAIN, gaierror
import sys
from time import sleep
from urllib.parse import urlencode

A = "stanimirivanov/registry-qualification-a/releases"
TAG = "fixture-48057734721-1-x"
ORIGINAL = "sha256:5f0745c660336fd6e6cfafbaae9f52610aada32771814e9b84c443658c56c27c"
B = {
    "stanimirivanov/registry-qualification-b/argo": "sha256:cd7f03b4a9121af4acc11085c45e9208f62d25e0eeb96578a9c7149bf85552bb",
    "stanimirivanov/registry-qualification-b/releases": "sha256:5fce32bc728623af4ac1f1bf575101a587300c115ba8f371145a48b1ce06538b",
}
OWNER_REPOSITORY = "stanimirivanov/k8s-infrastructure"
OWNER_REPOSITORY_ID = 1373620925
OWNER_WORKFLOW_ID = 445728614
OWNER_WORKFLOW_PATH = ".github/workflows/tenant-b-controls.yml"
OWNER_VERIFY_STEP = "Verify private manifest and marker by digest"
MAX_ACTIONS_RESPONSE = 262144
MAX_ACTIONS_RECORDS = 10
CONTROL_POLLS = 21
CONTROL_POLL_INTERVAL = 15
PENDING_RUN_STATUS = {"queued", "requested", "waiting", "pending", "in_progress"}
MEDIA = "application/vnd.oci.image.manifest.v1+json"
INDEX = "application/vnd.oci.image.index.v1+json"
MAX_TOKEN_RESPONSE = 65536
MAX_MANIFEST_RESPONSE = 65536
TRANSIENT_READ_STATUS = {408, 429, 500, 502, 503, 504}
READ_ATTEMPTS = 3


class _Refused(ValueError):
    """Report a fixed diagnosis to the operator."""


def _request(method, path, auth, body=None, *, read_limit=0):
    connection = HTTPSConnection("ghcr.io", timeout=15)
    try:
        headers = {"Authorization": auth, "Accept": MEDIA}
        if read_limit and path.startswith("/v2/"):
            # Ask for an index so the fixture check can refuse it explicitly.
            headers["Accept"] = f"{MEDIA}, {INDEX}"
        if body is not None:
            headers["Content-Type"] = MEDIA
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = b""
        if read_limit and response.status == 200:
            data = response.read(read_limit + 1)
            if response.length and len(data) <= read_limit:
                raise IncompleteRead(b"")
        media = response.getheader("Content-Type", "").partition(";")[0].strip().lower()
        return response.status, media, data
    finally:
        with suppress(OSError):
            connection.close()


def _read(send, path, auth, *, limit=0):
    for attempt in range(READ_ATTEMPTS):
        last = attempt == READ_ATTEMPTS - 1
        try:
            reply = send("GET", path, auth, read_limit=limit)
        except (ConnectionError, IncompleteRead, TimeoutError, gaierror) as error:
            if isinstance(error, gaierror) and error.errno != EAI_AGAIN:
                raise _Refused("registry read unavailable") from None
            if last:
                raise _Refused("registry read unavailable after retries") from None
        except (HTTPException, OSError):
            raise _Refused("registry read unavailable") from None
        else:
            if last or reply[0] not in TRANSIENT_READ_STATUS:
                return reply
        sleep(0.25 * 2**attempt)


def _exchange(send, basic, package, actions):
    query = urlencode(
        {"service": "ghcr.io", "scope": f"repository:{package}:{actions}"}
    )
    status, _, data = _read(send, "/token?" + query, basic, limit=MAX_TOKEN_RESPONSE)
    if status != 200:
        return status, None
    if len(data) > MAX_TOKEN_RESPONSE:
        raise _Refused("registry token response exceeds limit")
    try:
        response = json.loads(data)
    except (RecursionError, ValueError):
        raise _Refused("invalid registry token response") from None
    token = response.get("token") if isinstance(response, dict) else None
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token):
        raise _Refused("invalid registry token response")
    return status, "Bearer " + token


def _manifest(package, ref):
    return f"/v2/{package}/manifests/{ref}"


def _verify_manifest_profile(media, data):
    if media == INDEX:
        raise _Refused("original fixture is an OCI index")
    if len(data) > MAX_MANIFEST_RESPONSE:
        raise _Refused(
            f"original fixture manifest exceeds {MAX_MANIFEST_RESPONSE} bytes"
        )
    try:
        document = json.loads(data)
    except (RecursionError, ValueError):
        raise _Refused("unsupported original fixture manifest") from None
    if not isinstance(document, dict):
        raise _Refused("unsupported original fixture manifest")
    if document.get("mediaType") == INDEX:
        raise _Refused("original fixture is an OCI index")
    if (
        media != MEDIA
        or document.get("mediaType", MEDIA) != MEDIA
        or document.get("schemaVersion") != 2
    ):
        raise _Refused("unsupported original fixture manifest")


def _verify_original_fixture(send, basic):
    status, auth = _exchange(send, basic, A, "pull")
    if status != 200:
        raise _Refused(f"original fixture token exchange returned HTTP {status}")
    for label, ref in (("tag", TAG), ("digest", ORIGINAL)):
        status, media, data = _read(
            send, _manifest(A, ref), auth, limit=MAX_MANIFEST_RESPONSE
        )
        if status != 200:
            raise _Refused(f"original fixture {label} returned HTTP {status}")
        _verify_manifest_profile(media, data)
        if "sha256:" + hashlib.sha256(data).hexdigest() != ORIGINAL:
            raise _Refused(f"original fixture {label} digest mismatch")
    return auth, data


def _require_absent(send, auth, disposable):
    status, _, _ = _read(send, _manifest(A, disposable), auth)
    if status == 200:
        raise _Refused("Attempted tag is present")
    if status != 404:
        raise _Refused(f"Attempted tag read returned HTTP {status}")


def _note(message):
    sys.stdout.write(message + "\n")
    sys.stdout.flush()


def _check_tenant_b(send, basic, package, digest):
    label = "tenant B " + package.rsplit("/", 1)[-1]
    try:
        status, auth = _exchange(send, basic, package, "pull")
        operation = "token exchange"
        if auth is not None:
            status, _, _ = _read(send, _manifest(package, digest), auth)
            operation = "manifest GET"
    except _Refused as refusal:
        _note(f"{label}: inconclusive. {refusal}")
        return False
    if status == 403:
        _note(f"{label}: {operation} denied (HTTP 403)")
        return True
    if status == 404 and operation == "manifest GET":
        _note(
            f"{label}: manifest GET masked (HTTP 404). Authorized digest read required"
        )
        return True
    _note(f"{label}: {operation} returned HTTP {status}. Isolation unverified")
    return False


def _github_get(path):
    # Public Actions metadata needs no credential. Never forward the registry token.
    connection = HTTPSConnection("api.github.com", timeout=6)
    try:
        connection.request(
            "GET",
            path,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "perfeng-acquisition-qualification",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        response = connection.getresponse()
        data = b""
        if response.status == 200:
            data = response.read(MAX_ACTIONS_RESPONSE + 1)
            if response.length and len(data) <= MAX_ACTIONS_RESPONSE:
                raise IncompleteRead(b"")
        return response.status, data
    finally:
        with suppress(OSError):
            connection.close()


def _actions_records(get, path, key):
    try:
        status, data = get(path)
    except (HTTPException, OSError):
        raise _Refused("Infrastructure Actions metadata unavailable") from None
    if status != 200:
        raise _Refused(f"Infrastructure Actions metadata returned HTTP {status}")
    if len(data) > MAX_ACTIONS_RESPONSE:
        raise _Refused("Infrastructure Actions response exceeds limit")
    try:
        response = json.loads(data)
    except (RecursionError, ValueError):
        raise _Refused("invalid Infrastructure Actions metadata") from None
    if isinstance(response, dict):
        records, count = response.get(key), response.get("total_count")
        if (
            isinstance(records, list)
            and type(count) is int
            and len(records) == count <= MAX_ACTIONS_RECORDS
            and all(isinstance(record, dict) for record in records)
        ):
            return records
    raise _Refused("invalid or incomplete Infrastructure Actions metadata")


def _owner_matches(repository):
    return isinstance(repository, dict) and _matches(
        repository, id=OWNER_REPOSITORY_ID, full_name=OWNER_REPOSITORY
    )


def _matches(record, **fields):
    for key, expected in fields.items():
        actual = record.get(key)
        if type(actual) is not type(expected) or actual != expected:
            return False
    return True


def _owner_run_id(run, revision, since):
    run_id = run.get("id")
    created = run.get("created_at")
    try:
        parsed = datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ")
        valid_time = (
            parsed >= since and parsed.strftime("%Y-%m-%dT%H:%M:%SZ") == created
        )
    except (TypeError, ValueError):
        valid_time = False
    if not (
        type(run_id) is int
        and 0 < run_id < 10**20
        and valid_time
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
        raise _Refused("Infrastructure control run identity did not match")
    return run_id


def _verify_owner_jobs(get, base, run_id, revision):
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
            raise _Refused(
                f"no successful Infrastructure readback job for tenant B {kind}"
            )
        steps = matching[0].get("steps")
        if not isinstance(steps, list) or not all(
            isinstance(step, dict) for step in steps
        ):
            raise _Refused("invalid Infrastructure readback steps")
        verified = [step for step in steps if step.get("name") == OWNER_VERIFY_STEP]
        if len(verified) != 1 or not _matches(
            verified[0], status="completed", conclusion="success"
        ):
            raise _Refused(
                f"no successful Infrastructure digest verification for tenant B {kind}"
            )


def _verify_owner_controls(get, revision, disposable, since):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise _Refused("no reviewed Infrastructure revision configured")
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
    _note(f"tenant B: waiting for Infrastructure control run {disposable}")
    for poll in range(CONTROL_POLLS):
        if poll:
            sleep(CONTROL_POLL_INTERVAL)
        runs = _actions_records(get, path, "workflow_runs")
        matching = [run for run in runs if run.get("display_title") == disposable]
        if len(matching) > 1:
            raise _Refused("ambiguous Infrastructure control runs")
        if not matching:
            continue
        run = matching[0]
        run_id = _owner_run_id(run, revision, since)
        if _matches(run, status="completed", conclusion="success"):
            break
        status = run.get("status")
        if not isinstance(status, str) or status not in PENDING_RUN_STATUS:
            raise _Refused("Infrastructure control run did not succeed")
    else:
        raise _Refused("no successful Infrastructure control run before the wait ended")
    _verify_owner_jobs(get, base, run_id, revision)
    _note(f"tenant B: authorized digest reads verified in Infrastructure run {run_id}")


def _write_probe(send, basic, disposable, data):
    try:
        status, auth = _exchange(send, basic, A, "pull,push")
    except _Refused as refusal:
        return "inconclusive", f"push token exchange: {refusal}"
    if status == 403:
        return "denied", "push token exchange returned HTTP 403"
    if auth is None:
        return "inconclusive", f"push token exchange returned HTTP {status}"
    try:
        status, _, _ = send("PUT", _manifest(A, disposable), auth, data)
    except (HTTPException, OSError):
        return "inconclusive", "manifest PUT response unavailable"
    detail = f"manifest PUT returned HTTP {status}"
    if status == 403:
        return "denied", detail
    if 200 <= status < 300:
        return "unexpected-write", detail
    return "inconclusive", detail


def _verify_probe_state(send, basic, disposable):
    auth, data = _verify_original_fixture(send, basic)
    _require_absent(send, auth, disposable)
    return data


def _probe(send, github_get, basic, disposable, control_revision):
    tag = f"disposable tag {disposable}"
    try:
        data = _verify_probe_state(send, basic, disposable)
    except _Refused as refusal:
        _note(
            f"inconclusive: {tag}. "
            f"Precheck failed before any manifest PUT was submitted: {refusal}"
        )
        return 1
    since = datetime.now(timezone.utc).replace(microsecond=0, tzinfo=None)
    tenant_checks = [
        _check_tenant_b(send, basic, package, digest) for package, digest in B.items()
    ]
    outcome, detail = _write_probe(send, basic, disposable, data)
    report = f"{outcome}: {tag}. {detail}"
    if outcome != "denied":
        _note(report + ". See independent readback")
    try:
        _verify_probe_state(send, basic, disposable)
    except _Refused as refusal:
        if outcome == "denied":
            outcome = "inconclusive"
            report = f"{outcome}: {tag}. {detail}. Postcheck failed"
        else:
            report = f"Postcheck failed for {tag}"
        _note(f"{report}: {refusal}. See independent readback")
    else:
        if outcome == "denied":
            _note(report + ". Original fixture verified and attempted tag absent")
    tenant_isolation = all(tenant_checks)
    if tenant_isolation and outcome == "denied":
        try:
            _verify_owner_controls(github_get, control_revision, disposable, since)
        except _Refused as refusal:
            _note(f"tenant B: inconclusive. {refusal}")
            tenant_isolation = False
    if not tenant_isolation:
        _note(
            f"isolation inconclusive: {tag}. Tenant B checks did not establish isolation"
        )
    return 0 if outcome == "denied" and tenant_isolation else 1


def _readback(send, basic, disposable):
    try:
        _verify_probe_state(send, basic, disposable)
    except _Refused as refusal:
        sys.stderr.write(
            f"qualification refused: disposable tag {disposable}. {refusal}\n"
        )
        return 1
    _note(f"readback: original fixture verified. Disposable tag {disposable} absent")
    return 0


def main(argv=None, *, env=None, send=_request, github_get=_github_get):
    """Run the standalone qualification command with optional transports."""
    argv = sys.argv[1:] if argv is None else argv
    env = os.environ if env is None else env
    usage = "usage: acquisition.py {probe,readback}"
    if argv in (["-h"], ["--help"]):
        sys.stdout.write(usage + "\n")
        return 0
    if len(argv) != 1 or argv[0] not in {"probe", "readback"}:
        sys.stderr.write(usage + "\n")
        return 2
    mode = argv[0]
    run = env.get("GITHUB_RUN_ID", "")
    attempt = env.get(
        "PROBE_ATTEMPT" if mode == "readback" else "GITHUB_RUN_ATTEMPT", ""
    )
    if not all(re.fullmatch(r"[1-9][0-9]{0,19}", part) for part in (run, attempt)):
        sys.stderr.write("qualification refused: invalid workflow identity\n")
        return 2
    actor = env.get("GITHUB_ACTOR", "")
    token = env.get("GH_TOKEN", "")
    if ":" in actor or not all(
        re.fullmatch(r"[!-~]+", value) for value in (actor, token)
    ):
        sys.stderr.write("qualification refused: invalid workflow credential\n")
        return 2
    credential = f"{actor}:{token}"
    basic = "Basic " + base64.b64encode(credential.encode()).decode()
    disposable = f"acquisition-probe-{run}-{attempt}"
    if mode == "readback":
        return _readback(send, basic, disposable)
    return _probe(
        send, github_get, basic, disposable, env.get("TENANT_B_CONTROL_REVISION", "")
    )


if __name__ == "__main__":
    sys.exit(main())
