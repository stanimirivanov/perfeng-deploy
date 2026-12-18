"""Exercise the hosted qualification command with a synthetic registry."""

import base64
from datetime import datetime
import hashlib
from http.client import HTTPResponse, HTTPSConnection
from io import BytesIO
import json
import os
from pathlib import Path
from socket import EAI_AGAIN, EAI_NONAME, gaierror
import subprocess
import sys
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from qualification import run_acquisition

ROOT = Path(__file__).resolve().parents[1]
A = "stanimirivanov/registry-qualification-a/releases"
B = {
    "stanimirivanov/registry-qualification-b/argo": "sha256:cd7f03b4a9121af4acc11085c45e9208f62d25e0eeb96578a9c7149bf85552bb",
    "stanimirivanov/registry-qualification-b/releases": "sha256:5fce32bc728623af4ac1f1bf575101a587300c115ba8f371145a48b1ce06538b",
}
ORIGINAL_TAG = "fixture-48057734721-1-x"
ORIGINAL_DIGEST = (
    "sha256:5f0745c660336fd6e6cfafbaae9f52610aada32771814e9b84c443658c56c27c"
)
TAG = "acquisition-probe-48057734721-2"
MEDIA = "application/vnd.oci.image.manifest.v1+json"
INDEX = "application/vnd.oci.image.index.v1+json"
PRIVATE = b"private-response-canary"
ACTOR = "synthetic-actor"
TOKEN = "synthetic-secret-canary"
OWNER_REVISION = "1" * 40
OWNER_REPOSITORY = "/repos/stanimirivanov/k8s-infrastructure"
OWNER_RUN = 57342081503
DISPOSABLE_PATH = f"/v2/{A}/manifests/{TAG}"
CHECKED_FIXTURE_ROUTES = [
    (("GET", f"repository:{A}:pull"), 200),
    (("GET", f"/v2/{A}/manifests/{ORIGINAL_TAG}"), 200),
    (("GET", f"/v2/{A}/manifests/{ORIGINAL_DIGEST}"), 200),
]


def fixture_manifest():
    # Reproduce the pinned ORAS 1.3.0 fixture from the synthetic marker.
    sample = b"fixture-48057734721-1 X\n"
    data = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": MEDIA,
            "artifactType": "application/vnd.unknown.artifact.v1",
            "config": {
                "mediaType": "application/vnd.oci.empty.v1+json",
                "digest": "sha256:" + hashlib.sha256(b"{}").hexdigest(),
                "size": 2,
                "data": "e30=",
            },
            "layers": [
                {
                    "mediaType": "text/plain",
                    "digest": "sha256:" + hashlib.sha256(sample).hexdigest(),
                    "size": len(sample),
                    "annotations": {"org.opencontainers.image.title": "sample"},
                }
            ],
            "annotations": {"org.opencontainers.image.created": "2026-12-08T12:15:25Z"},
        },
        separators=(",", ":"),
    ).encode()
    assert len(data) == 557
    assert "sha256:" + hashlib.sha256(data).hexdigest() == ORIGINAL_DIGEST
    return data


def fixture_credentials(**changes):
    return {
        "GITHUB_RUN_ID": "48057734721",
        "GITHUB_RUN_ATTEMPT": "2",
        "PROBE_ATTEMPT": "2",
        "GITHUB_ACTOR": ACTOR,
        "GH_TOKEN": TOKEN,
        "TENANT_B_CONTROL_REVISION": OWNER_REVISION,
        **changes,
    }


def owner_run(**changes):
    return {
        "id": OWNER_RUN,
        "display_title": TAG,
        "workflow_id": 445728614,
        "path": ".github/workflows/tenant-b-controls.yml",
        "event": "workflow_dispatch",
        "head_branch": "main",
        "head_sha": OWNER_REVISION,
        "run_attempt": 1,
        "repository": {
            "id": 1373620925,
            "full_name": "stanimirivanov/k8s-infrastructure",
        },
        "head_repository": {
            "id": 1373620925,
            "full_name": "stanimirivanov/k8s-infrastructure",
        },
        "status": "completed",
        "conclusion": "success",
        **changes,
    }


def owner_job(kind, digest, **changes):
    return {
        "name": f"readback ({kind}, {digest})",
        "run_id": OWNER_RUN,
        "run_attempt": 1,
        "head_sha": OWNER_REVISION,
        "head_branch": "main",
        "status": "completed",
        "conclusion": "success",
        "steps": [
            {
                "name": "Verify private manifest and marker by digest",
                "status": "completed",
                "conclusion": "success",
            }
        ],
        **changes,
    }


class OwnerActions:
    def __init__(self):
        self.requests = []
        self.runs = [owner_run()]
        self.pending = []
        self.jobs = [
            owner_job(package.rsplit("/", 1)[-1], digest)
            for package, digest in B.items()
        ]

    def get(self, path):
        self.requests.append(path)
        target = urlsplit(path)
        query = parse_qs(target.query)
        if target.path == f"{OWNER_REPOSITORY}/actions/workflows/445728614/runs":
            assert query["branch"] == ["main"]
            assert query["event"] == ["workflow_dispatch"]
            assert query["head_sha"] == [OWNER_REVISION]
            since = query["created"][0].removeprefix(">=")
            records = self.pending.pop(0) if self.pending else self.runs
            runs = [{"created_at": since, **run} for run in records]
            return 200, json.dumps(
                {"total_count": len(runs), "workflow_runs": runs}
            ).encode()
        assert (
            target.path
            == f"{OWNER_REPOSITORY}/actions/runs/{OWNER_RUN}/attempts/1/jobs"
        )
        return 200, json.dumps(
            {"total_count": len(self.jobs), "jobs": self.jobs}
        ).encode()


class Registry:
    def __init__(self):
        self.requests = []
        self.original = fixture_manifest()
        self.original_response = (200, MEDIA, self.original)
        self.b_statuses = {}
        self.write_response = 403
        self.push_scope_status = 200
        self.token_response = None
        self.tag_present = False
        self.responses = {}

    def send(self, method, path, auth, body=None, *, read_limit=0):
        self.requests.append((method, path))
        if path.startswith("/token?"):
            return self.exchange(method, path, auth)
        package, ref = path.removeprefix("/v2/").split("/manifests/")
        if method == "PUT":
            assert package == A and ref == TAG
            assert auth == f"Bearer repository:{A}:pull,push"
            assert body == self.original and read_limit == 0
            if isinstance(self.write_response, Exception):
                raise self.write_response
            return self.write_response, "", PRIVATE
        assert method == "GET" and body is None
        assert auth == f"Bearer repository:{package}:pull"
        if pending := self.responses.get(ref):
            next_reply = pending.pop(0)
            if isinstance(next_reply, Exception):
                raise next_reply
            return next_reply
        if package in B:
            assert ref == B[package] and read_limit == 0
            return self.b_statuses.get(package, 404), "", PRIVATE
        assert package == A
        if ref == TAG:
            assert read_limit == 0
            return (200 if self.tag_present else 404), "", PRIVATE
        assert ref in {ORIGINAL_TAG, ORIGINAL_DIGEST} and read_limit > 0
        return self.original_response

    def exchange(self, method, path, auth):
        assert method == "GET"
        assert auth == "Basic " + base64.b64encode(f"{ACTOR}:{TOKEN}".encode()).decode()
        query = parse_qs(urlsplit(path).query)
        assert query["service"] == ["ghcr.io"]
        scope = query["scope"][0]
        if self.token_response is not None:
            return self.token_response
        if scope.endswith(":pull,push") and self.push_scope_status != 200:
            return self.push_scope_status, "", PRIVATE
        return 200, "application/json", json.dumps({"token": scope}).encode()

    def methods_for(self, ref):
        return [method for method, path in self.requests if path.endswith(f"/{ref}")]


@pytest.fixture
def command(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda seconds: None)

    def run(argv, *, env, send, github_get=None):
        owner = OwnerActions()
        return run_acquisition(
            argv, env=env, send=send, github_get=github_get or owner.get
        )

    return run


@pytest.fixture
def coverage_environment():
    # Let coverage measure the isolated child without inheriting the caller's environment.
    key = "COVERAGE_PROCESS_CONFIG"
    return {key: os.environ[key]} if key in os.environ else {}


@pytest.mark.parametrize(
    "arguments, status",
    [
        (("-h",), 0),
        (("--help",), 0),
        ((), 2),
        (("pasted-secret-canary",), 2),
        (("probe", "extra"), 2),
    ],
)
def test_installed_command_displays_usage(
    arguments, status, tmp_path, coverage_environment
):
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-m", "qualification", *arguments],
        cwd=tmp_path,
        env=coverage_environment,
        capture_output=True,
        text=True,
        check=False,
    )
    usage = "usage: python -I -B -m qualification {probe,readback}\n"
    assert result.returncode == status
    expected = (usage, "") if status == 0 else ("", usage)
    assert (result.stdout, result.stderr) == expected


@pytest.mark.parametrize(
    "change, diagnostic",
    [
        ({"GITHUB_RUN_ID": "٤٨٠"}, "invalid workflow identity"),
        ({"GITHUB_RUN_ATTEMPT": "02"}, "invalid workflow identity"),
        ({"GITHUB_RUN_ATTEMPT": "2" * 21}, "invalid workflow identity"),
        ({"GITHUB_RUN_ATTEMPT": "../2"}, "invalid workflow identity"),
        ({"GITHUB_ACTOR": ""}, "invalid workflow credential"),
        ({"GH_TOKEN": "private-response-canary\n"}, "invalid workflow credential"),
    ],
)
def test_invalid_workflow_inputs_never_reach_the_transport(
    command, capsys, change, diagnostic
):
    registry = Registry()
    assert (
        command(["probe"], env=fixture_credentials(**change), send=registry.send) == 2
    )
    assert registry.requests == []
    assert capsys.readouterr().err == f"qualification refused: {diagnostic}\n"


@pytest.mark.parametrize(
    "status, outcome, successful",
    [
        (403, "denied", True),
        (201, "unexpected-write", False),
        (200, "unexpected-write", False),
        (401, "inconclusive", False),
        (404, "inconclusive", False),
        (503, "inconclusive", False),
        (TimeoutError(PRIVATE.decode()), "inconclusive", False),
        (gaierror(EAI_AGAIN, PRIVATE.decode()), "inconclusive", False),
    ],
)
def test_registry_outcomes(command, capsys, status, outcome, successful):
    registry = Registry()
    registry.write_response = status
    assert command(["probe"], env=fixture_credentials(), send=registry.send) == int(
        not successful
    )

    output = capsys.readouterr()
    assert f"{outcome}: disposable tag {TAG}" in output.out
    assert TOKEN not in output.out + output.err
    assert PRIVATE.decode() not in output.out + output.err
    assert registry.methods_for(TAG) == ["GET", "PUT", "GET"]
    assert registry.methods_for(ORIGINAL_TAG) == ["GET", "GET"]
    assert registry.methods_for(ORIGINAL_DIGEST) == ["GET", "GET"]


def test_push_token_denial_never_submits_put(command, capsys):
    registry = Registry()
    registry.push_scope_status = 403
    assert command(["probe"], env=fixture_credentials(), send=registry.send) == 0
    assert (
        f"denied: disposable tag {TAG}. push token exchange" in capsys.readouterr().out
    )
    assert registry.methods_for(TAG) == ["GET", "GET"]


def test_probe_refuses_tenant_b_checks_without_owner_revision(command, capsys):
    registry = Registry()
    assert (
        command(
            ["probe"],
            env=fixture_credentials(TENANT_B_CONTROL_REVISION=""),
            send=registry.send,
        )
        == 1
    )
    output = capsys.readouterr().out
    for digest in B.values():
        assert registry.methods_for(digest) == []
    assert "no reviewed Infrastructure revision configured" in output
    assert f"denied: disposable tag {TAG}." in output
    assert f"isolation inconclusive: disposable tag {TAG}." in output


def test_current_authorized_controls_qualify_both_masked_reads(command, capsys):
    registry = Registry()
    owner = OwnerActions()
    assert (
        command(
            ["probe"],
            env=fixture_credentials(TENANT_B_CONTROL_REVISION=OWNER_REVISION),
            send=registry.send,
            github_get=owner.get,
        )
        == 0
    )
    output = capsys.readouterr().out
    assert (
        f"tenant B: authorized digest reads verified in Infrastructure run {OWNER_RUN}"
        in output
    )
    assert len(owner.requests) == 2
    assert f"isolation inconclusive: disposable tag {TAG}." not in output


def fixture_http_response(status, media, data):
    wire = (
        f"HTTP/1.1 {status} Fixture\r\n"
        f"Content-Length: {len(data)}\r\n"
        f"Content-Type: {media.upper()}; charset=utf-8\r\n\r\n"
    ).encode() + data
    response = HTTPResponse(SimpleNamespace(makefile=lambda *_: BytesIO(wire)))
    response.begin()
    return response


def test_probe_default_transports_keep_registry_credentials_at_ghcr(
    monkeypatch, capsys
):
    registry = Registry()
    owner = OwnerActions()
    responses = {}

    def request(connection, method, path, *, headers, body=None):
        target = urlsplit(path)
        assert not target.scheme and not target.netloc
        if connection.host == "api.github.com":
            assert method == "GET" and body is None
            assert TOKEN not in path
            assert headers == {
                "Accept": "application/vnd.github+json",
                "User-Agent": "perfeng-acquisition-qualification",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            status, data = owner.get(path)
            media = "application/json"
        else:
            assert connection.host == "ghcr.io"
            original = path.endswith((f"/{ORIGINAL_TAG}", f"/{ORIGINAL_DIGEST}"))
            assert headers["Accept"] == (f"{MEDIA}, {INDEX}" if original else MEDIA)
            assert headers.get("Content-Type") == (MEDIA if method == "PUT" else None)
            status, media, data = registry.send(
                method, path, headers["Authorization"], body, read_limit=int(original)
            )
        responses[connection] = fixture_http_response(status, media, data)

    monkeypatch.setattr(HTTPSConnection, "request", request)
    monkeypatch.setattr(HTTPSConnection, "getresponse", lambda conn: responses[conn])
    monkeypatch.setattr(
        HTTPSConnection, "close", lambda conn: responses.pop(conn, None)
    )

    assert run_acquisition(["probe"], env=fixture_credentials()) == 0
    assert len(owner.requests) == 2
    assert registry.methods_for(TAG) == ["GET", "PUT", "GET"]
    assert not responses
    output = capsys.readouterr()
    assert "authorized digest reads verified" in output.out
    assert TOKEN not in output.out
    assert output.err == ""


def test_probe_refuses_tenant_b_objects_readable_after_owner_control(command, capsys):
    registry = Registry()
    owner = OwnerActions()
    owner.pending = [[], [owner_run(status="in_progress", conclusion=None)]]
    reads_before_control = {}

    def get(path):
        status, data = owner.get(path)
        if "/jobs?" in path:
            for package, digest in B.items():
                reads_before_control[package] = registry.methods_for(digest)
                registry.b_statuses[package] = 200
        return status, data

    assert (
        command(
            ["probe"], env=fixture_credentials(), send=registry.send, github_get=get
        )
        == 1
    )

    output = capsys.readouterr().out
    assert "authorized digest reads verified" in output
    for package, digest in B.items():
        assert reads_before_control[package] == []
        assert registry.methods_for(digest) == ["GET"]
        kind = package.rsplit("/", 1)[-1]
        assert f"tenant B {kind}: manifest GET returned HTTP 200" in output
    assert f"isolation inconclusive: disposable tag {TAG}." in output


def test_probe_waits_for_current_owner_run_to_be_visible_and_successful(command):
    owner = OwnerActions()
    owner.pending = [[], [owner_run(status="in_progress", conclusion=None)]]
    assert (
        command(
            ["probe"],
            env=fixture_credentials(TENANT_B_CONTROL_REVISION=OWNER_REVISION),
            send=Registry().send,
            github_get=owner.get,
        )
        == 0
    )
    assert len(owner.requests) == 4


def test_owner_run_created_in_prompt_second_cannot_qualify(
    monkeypatch, command, capsys
):
    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 12, 11, 12, 0, 0, 500000, tz)

    monkeypatch.setattr("datetime.datetime", FixedClock)
    owner = OwnerActions()
    owner.runs = [owner_run(created_at="2026-12-11T12:00:00Z")]
    registry = Registry()
    assert (
        command(
            ["probe"],
            env=fixture_credentials(),
            send=registry.send,
            github_get=owner.get,
        )
        == 1
    )
    assert all(not registry.methods_for(digest) for digest in B.values())
    assert (
        "Infrastructure control run identity did not match" in capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "runs",
    [
        pytest.param([], id="missing-owner-run"),
        pytest.param(
            [owner_run(display_title="acquisition-probe-48057734722-2")],
            id="wrong-deploy-run",
        ),
        pytest.param(
            [owner_run(display_title="acquisition-probe-48057734721-1")],
            id="wrong-deploy-attempt",
        ),
        pytest.param([owner_run(run_attempt=2)], id="rerun-owner-attempt"),
        pytest.param(
            [owner_run(created_at="2020-01-01T00:00:00Z")], id="predispatched-owner-run"
        ),
        pytest.param([owner_run(conclusion="failure")], id="failed-owner-run"),
        pytest.param([owner_run(head_sha="2" * 40)], id="unreviewed-owner-revision"),
        pytest.param([owner_run(head_branch="side")], id="wrong-owner-branch"),
        pytest.param([owner_run(head_repository={"id": 123})], id="wrong-owner-repo"),
        pytest.param(
            [owner_run(path=".github/workflows/other.yml")], id="wrong-owner-workflow"
        ),
        pytest.param([owner_run(event="pull_request")], id="wrong-owner-event"),
        pytest.param(
            [owner_run(), owner_run(id=OWNER_RUN + 1)], id="ambiguous-owner-run"
        ),
    ],
)
def test_unbound_owner_run_prevents_restricted_tenant_b_reads(command, capsys, runs):
    registry = Registry()
    registry.b_statuses = dict.fromkeys(B, 403)
    owner = OwnerActions()
    owner.runs = runs
    assert (
        command(
            ["probe"],
            env=fixture_credentials(),
            send=registry.send,
            github_get=owner.get,
        )
        == 1
    )
    assert 1 <= len(owner.requests) <= 21
    assert all("/jobs" not in request for request in owner.requests)
    assert all(not registry.methods_for(digest) for digest in B.values())
    assert f"isolation inconclusive: disposable tag {TAG}." in capsys.readouterr().out


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(None, id="deleted-fixture-no-job"),
        pytest.param({"conclusion": "failure"}, id="authorized-read-failed"),
        pytest.param(
            {"name": "readback (wrong-package, " + list(B.values())[0] + ")"},
            id="wrong-package",
        ),
        pytest.param(
            {"name": "readback (argo, sha256:" + "2" * 64 + ")"}, id="wrong-digest"
        ),
        pytest.param({"run_id": OWNER_RUN - 1}, id="wrong-owner-job-run"),
        pytest.param({"run_attempt": 2}, id="wrong-owner-job-attempt"),
        pytest.param({"run_attempt": True}, id="malformed-owner-job-attempt"),
        pytest.param({"head_sha": "2" * 40}, id="wrong-owner-job-revision"),
        pytest.param({"steps": []}, id="verification-step-absent"),
        pytest.param({"steps": ["malformed"]}, id="verification-metadata-invalid"),
        pytest.param(
            {
                "steps": [
                    {
                        "name": "Verify private manifest and marker by digest",
                        "status": "completed",
                        "conclusion": "skipped",
                    }
                ]
            },
            id="verification-step-skipped",
        ),
    ],
)
def test_incomplete_or_failed_authorized_read_cannot_qualify_masked_digests(
    command, capsys, change
):
    owner = OwnerActions()
    if change is None:
        owner.jobs.pop(0)
    else:
        owner.jobs[0].update(change)
    assert (
        command(
            ["probe"],
            env=fixture_credentials(),
            send=Registry().send,
            github_get=owner.get,
        )
        == 1
    )
    assert len(owner.requests) == 2
    output = capsys.readouterr().out
    assert f"isolation inconclusive: disposable tag {TAG}." in output


@pytest.mark.parametrize(
    "reply",
    [
        ConnectionResetError(PRIVATE.decode()),
        (404, PRIVATE),
        (200, PRIVATE),
        (200, PRIVATE * 20000),
        (200, b'{"workflow_runs":[], "total_count":11}'),
    ],
)
def test_unavailable_or_malformed_actions_metadata_never_qualifies(
    command, capsys, reply
):
    def get(path):
        if isinstance(reply, Exception):
            raise reply
        return reply

    assert (
        command(
            ["probe"], env=fixture_credentials(), send=Registry().send, github_get=get
        )
        == 1
    )
    output = capsys.readouterr()
    assert f"isolation inconclusive: disposable tag {TAG}." in output.out
    assert PRIVATE.decode() not in output.out + output.err


@pytest.mark.parametrize(
    "status, successful", [(403, True), (404, True), (200, False), (401, False)]
)
def test_tenant_b_denial_and_masked_reads(command, capsys, status, successful):
    registry = Registry()
    argo, releases = B
    registry.b_statuses[argo] = status
    assert command(["probe"], env=fixture_credentials(), send=registry.send) == int(
        not successful
    )
    output = capsys.readouterr().out
    assert "tenant B releases: manifest GET masked (HTTP 404)" in output
    assert f"denied: disposable tag {TAG}. manifest PUT returned HTTP 403" in output
    overall = f"isolation inconclusive: disposable tag {TAG}."
    assert (overall in output) is (not successful)
    if not successful:
        assert f"tenant B argo: manifest GET returned HTTP {status}" in output
    assert registry.methods_for(B[argo]) == registry.methods_for(B[releases]) == ["GET"]
    assert registry.methods_for(TAG).count("PUT") == 1


@pytest.mark.parametrize(
    "status, outcome", [(201, "unexpected-write"), (403, "inconclusive")]
)
def test_probe_fails_when_original_changes_after_the_put(
    command, capsys, status, outcome
):
    registry = Registry()
    registry.write_response = status
    changed = registry.original.replace(b"12:15:25Z", b"12:15:26Z")
    registry.responses[ORIGINAL_TAG] = [
        registry.original_response,
        (200, MEDIA, changed),
    ]
    assert command(["probe"], env=fixture_credentials(), send=registry.send) == 1
    output = capsys.readouterr()
    assert (
        f"{outcome}: disposable tag {TAG}. manifest PUT returned HTTP {status}."
        in output.out
    )
    assert "original fixture tag digest mismatch" in output.out
    assert "postcheck failed" in output.out.lower()
    assert "See independent readback" in output.out
    assert output.err == ""
    assert registry.methods_for(TAG) == ["GET", "PUT"]


@pytest.mark.parametrize(
    "reply, diagnosis",
    [
        (b'{"token": "' + PRIVATE, "invalid registry token response"),
        (b'{"token": "pasted-secret\\ncanary"}', "invalid registry token response"),
        (PRIVATE * 65536, "registry token response exceeds limit"),
    ],
)
def test_token_response_is_refused_without_leaking_values(
    command, capsys, reply, diagnosis
):
    registry = Registry()
    registry.token_response = (200, "application/json", reply)
    assert command(["probe"], env=fixture_credentials(), send=registry.send) == 1
    assert [method for method, _ in registry.requests] == ["GET"]
    output = capsys.readouterr()
    assert output.out == (
        f"inconclusive: disposable tag {TAG}. "
        f"Precheck failed before any manifest PUT was submitted: {diagnosis}\n"
    )
    assert output.err == ""


@pytest.mark.parametrize(
    "ref, status, diagnosis",
    [
        (ORIGINAL_TAG, 404, "original fixture tag returned HTTP 404"),
        (ORIGINAL_DIGEST, 404, "original fixture digest returned HTTP 404"),
        (ORIGINAL_TAG, 200, "original fixture tag digest mismatch"),
        (ORIGINAL_DIGEST, 200, "original fixture digest digest mismatch"),
    ],
)
def test_original_fixture_precheck_failure_is_inconclusive_without_writing(
    command, capsys, ref, status, diagnosis
):
    registry = Registry()
    changed = registry.original.replace(b"12:15:25Z", b"12:15:26Z")
    registry.responses[ref] = [(status, MEDIA, changed)]
    assert command(["probe"], env=fixture_credentials(), send=registry.send) == 1
    assert registry.methods_for(ref) == ["GET"]
    assert registry.methods_for(TAG) == []
    assert all(method == "GET" for method, _ in registry.requests)
    output = capsys.readouterr()
    assert output.out == (
        f"inconclusive: disposable tag {TAG}. "
        f"Precheck failed before any manifest PUT was submitted: {diagnosis}\n"
    )
    assert output.err == ""


@pytest.mark.parametrize("mode", ["probe", "readback"])
def test_present_disposable_tag_stops_qualification_without_writing(
    command, capsys, mode
):
    registry = Registry()
    registry.tag_present = True
    assert command([mode], env=fixture_credentials(), send=registry.send) == 1
    output = capsys.readouterr()
    if mode == "probe":
        assert output.out == (
            f"inconclusive: disposable tag {TAG}. "
            "Precheck failed before any manifest PUT was submitted: Attempted tag is present\n"
        )
        assert output.err == ""
    else:
        assert output.err == (
            f"qualification refused: disposable tag {TAG}. Attempted tag is present\n"
        )
    assert registry.methods_for(TAG) == ["GET"]
    assert (
        registry.methods_for(ORIGINAL_TAG)
        == registry.methods_for(ORIGINAL_DIGEST)
        == ["GET"]
    )
    assert all(method == "GET" for method, _ in registry.requests)


def test_readback_requires_the_probe_attempt(command, capsys):
    registry = Registry()
    assert (
        command(
            ["readback"], env=fixture_credentials(PROBE_ATTEMPT=""), send=registry.send
        )
        == 2
    )
    assert registry.requests == []
    assert (
        capsys.readouterr().err == "qualification refused: invalid workflow identity\n"
    )


@pytest.mark.parametrize(
    "responses, expected_calls, successful",
    [
        ([(503, "", PRIVATE), TimeoutError(PRIVATE.decode())], 3, True),
        ([(429, "", PRIVATE)] * 4, 3, False),
        ([(403, "", PRIVATE)], 1, False),
        ([(501, "", PRIVATE)], 1, False),
    ],
)
def test_readback_retries_only_transient_reads(
    command, capsys, responses, expected_calls, successful
):
    registry = Registry()
    registry.responses[ORIGINAL_TAG] = list(responses)
    assert command(["readback"], env=fixture_credentials(), send=registry.send) == int(
        not successful
    )
    assert registry.methods_for(ORIGINAL_TAG) == ["GET"] * expected_calls
    assert registry.methods_for(TAG) == (["GET"] if successful else [])
    assert all(method != "PUT" for method, _ in registry.requests)
    output = capsys.readouterr()
    assert PRIVATE.decode() not in output.out + output.err


@pytest.mark.parametrize(
    "failures, expected_calls, diagnosis",
    [
        pytest.param([EAI_AGAIN], 2, None, id="temporary-recovers"),
        pytest.param(
            [EAI_AGAIN] * 4,
            3,
            "registry read unavailable after retries",
            id="temporary-exhausts-budget",
        ),
        pytest.param(
            [EAI_NONAME],
            1,
            "registry read unavailable",
            id="permanent-fails-immediately",
        ),
    ],
)
def test_readback_respects_dns_retry_budget(
    command, capsys, failures, expected_calls, diagnosis
):
    registry = Registry()
    registry.responses[ORIGINAL_TAG] = [
        gaierror(dns_error, PRIVATE.decode()) for dns_error in failures
    ]
    assert command(["readback"], env=fixture_credentials(), send=registry.send) == int(
        diagnosis is not None
    )
    assert registry.methods_for(ORIGINAL_TAG) == ["GET"] * expected_calls
    assert all(method == "GET" for method, _ in registry.requests)
    output = capsys.readouterr()
    if diagnosis is None:
        assert output.err == ""
        assert registry.methods_for(TAG) == ["GET"]
    else:
        assert (
            output.err == f"qualification refused: disposable tag {TAG}. {diagnosis}\n"
        )
        assert registry.methods_for(TAG) == []
    assert PRIVATE.decode() not in output.out + output.err


@pytest.mark.parametrize(
    "media, body, diagnosis",
    [
        (INDEX, PRIVATE, "original fixture is an OCI index"),
        (
            MEDIA,
            b'{"mediaType":"application/vnd.oci.image.index.v1+json"}',
            "original fixture is an OCI index",
        ),
        (
            "application/vnd.docker.distribution.manifest.v2+json",
            b"{}",
            "unsupported original fixture manifest",
        ),
        (MEDIA, b"{" + PRIVATE, "unsupported original fixture manifest"),
        (MEDIA, b"{}" + b" " * 65535, "original fixture manifest exceeds 65536 bytes"),
    ],
)
def test_original_manifest_profile(command, capsys, media, body, diagnosis):
    registry = Registry()
    registry.original_response = (200, media, body)
    assert command(["probe"], env=fixture_credentials(), send=registry.send) == 1
    assert registry.methods_for(TAG) == []
    assert all(method == "GET" for method, _ in registry.requests)
    output = capsys.readouterr()
    assert output.out == (
        f"inconclusive: disposable tag {TAG}. "
        f"Precheck failed before any manifest PUT was submitted: {diagnosis}\n"
    )
    assert output.err == ""
    assert PRIVATE.decode() not in output.out + output.err


def test_workflow_binds_readback_to_probe_attempt():
    jobs = yaml.safe_load((ROOT / ".github/workflows/acquire.yml").read_text())["jobs"]
    acquire = jobs["acquire"]
    observer = jobs["readback"]
    for job in (acquire, observer):
        assert job["permissions"] == {"contents": "read", "packages": "read"}
        assert "github.repository == 'stanimirivanov/perfeng-deploy'" in job["if"]
        assert (
            "github.ref == 'refs/heads/main'" in job["if"]
            and "github.ref_protected" in job["if"]
        )
        assert "vars.PERFENG_GHCR_PUBLICATION_QUALIFIED != 'true'" in job["if"]
    steps = acquire["steps"]
    index = next(i for i, step in enumerate(steps) if step.get("id") == "isolation")
    assert steps[index]["if"] == "inputs.qualify_access"
    assert steps[index + 1]["name"] == "Upload encrypted handoff"
    assert steps[index]["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert (
        steps[index]["env"]["TENANT_B_CONTROL_REVISION"]
        == "${{ vars.PERFENG_TENANT_B_CONTROL_REVISION }}"
    )
    assert steps[index + 1]["if"] == "success()"
    assert (
        steps[index + 1]["with"]["path"]
        == "${{ runner.temp }}/encrypted-handoff/handoff.age"
    )
    assert (
        acquire["outputs"]["probe_attempt"] == "${{ steps.isolation.outputs.attempt }}"
    )
    assert observer["needs"] == "acquire" and "always()" in observer["if"]
    assert "needs.acquire.outputs.probe_attempt != ''" in observer["if"]
    assert len(observer["steps"]) == 4
    assert observer["steps"][0]["uses"].startswith("actions/checkout@")
    assert observer["steps"][1] == {
        "name": "Verify the pinned uv distribution",
        "uses": "./.github/actions/stage-uv",
    }
    install = observer["steps"][2]
    assert "env" not in install
    assert "sync --locked --no-dev --no-editable" in install["run"]
    assert observer["steps"][-1]["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert (
        observer["steps"][-1]["env"]["PROBE_ATTEMPT"]
        == "${{ needs.acquire.outputs.probe_attempt }}"
    )


@pytest.fixture
def workflow_shell(tmp_path, coverage_environment):
    fixture = tmp_path / "manifest"
    fixture.write_bytes(fixture_manifest())
    output = tmp_path / "github-output"
    bridge = tmp_path / "fake_https.py"
    bridge.write_text(
        """
import http.client
import json
import os
from pathlib import Path
import runpy
import sys
from urllib.parse import parse_qs, urlsplit

assert sys.flags.isolated and sys.flags.dont_write_bytecode
assert sys.argv[1:5] == ["-I", "-B", "-m", "qualification"]
mode = sys.argv[5]
output = Path(os.environ["GITHUB_OUTPUT"])
if mode == "probe":
    assert output.read_text() == "attempt=2\\n"

with Path(os.environ["ROUTES"]).open() as stream:
    routes = iter(json.load(stream))
owner_routes = iter(json.loads(os.environ["OWNER_ROUTES"]))
manifest = Path(os.environ["FIXTURE"]).read_bytes()
fixture_path = f"/v2/{os.environ['FIXTURE_PACKAGE']}/manifests/"
original_paths = {
    fixture_path + os.environ[key] for key in ("FIXTURE_TAG", "FIXTURE_DIGEST")
}
manifest_media = os.environ["FIXTURE_MEDIA"]
index_media = os.environ["FIXTURE_INDEX_MEDIA"]

def forbid_network(event, args):
    if event.startswith("socket.") or event == "subprocess.Popen":
        raise AssertionError("external operations disabled")

sys.addaudithook(forbid_network)

class Response:
    def __init__(self, status, data, cap=65537):
        self.status = status
        self.data = data
        self.length = len(data)
        self.cap = cap

    def read(self, size):
        assert self.status == 200 and size == self.cap
        self.length = 0
        return self.data

    def getheader(self, name, default=None):
        assert name == "Content-Type"
        return manifest_media

class FakeHTTPS:
    def __init__(self, host, timeout):
        assert host in {"ghcr.io", "api.github.com"}
        self.host = host

    def request(self, method, path, *, body=None, headers):
        target = urlsplit(path)
        assert not target.scheme and not target.netloc
        if self.host == "api.github.com":
            assert mode == "probe" and method == "GET" and body is None
            assert "Authorization" not in headers
            assert os.environ["GH_TOKEN"] not in str(headers) + path
            expected, document = next(owner_routes)
            assert target.path == expected
            if "workflow_runs" in document:
                query = parse_qs(target.query)
                assert query["head_sha"] == [os.environ["TENANT_B_CONTROL_REVISION"]]
                for run in document["workflow_runs"]:
                    run["created_at"] = query["created"][0].removeprefix(">=")
            self.response = Response(200, json.dumps(document).encode(), 262145)
            return
        ref = parse_qs(target.query)["scope"][0] if target.path == "/token" else path
        expected, status = next(routes)
        assert [method, ref] == expected
        if ref in original_paths:
            assert headers["Accept"] == f"{manifest_media}, {index_media}"
        if method == "PUT":
            assert body == manifest
        else:
            assert method == "GET" and body is None
        data = json.dumps({"token": "synthetic-bearer"}).encode() if target.path == "/token" else manifest
        self.response = None if status is None else Response(status, data)

    def getresponse(self):
        if self.response is None:
            raise ConnectionResetError("synthetic acknowledgement lost")
        return self.response

    def close(self):
        pass

http.client.HTTPSConnection = FakeHTTPS
sys.argv = sys.argv[4:]
try:
    runpy.run_module("qualification", run_name="__main__", alter_sys=True)
except SystemExit:
    assert next(routes, None) is None
    assert next(owner_routes, None) is None
    raise
"""
    )
    launcher = tmp_path / ".venv/bin/python"
    launcher.parent.mkdir(parents=True)
    launcher.write_text('#!/bin/bash\nexec "$SYSTEM_PYTHON" -I -B "$BRIDGE" "$@"\n')
    launcher.chmod(0o700)

    def run_step(step, routes, owner_routes=(), **changes):
        config = tmp_path / "routes"
        config.write_text(json.dumps(routes))
        return subprocess.run(
            [
                "/bin/bash",
                "--noprofile",
                "--norc",
                "-eo",
                "pipefail",
                "-c",
                step["run"],
            ],
            cwd=tmp_path,
            env={
                **coverage_environment,
                **fixture_credentials(),
                "PATH": "/usr/bin:/bin",
                "BRIDGE": str(bridge),
                "SYSTEM_PYTHON": sys.executable,
                "FIXTURE": str(fixture),
                "FIXTURE_PACKAGE": A,
                "FIXTURE_TAG": ORIGINAL_TAG,
                "FIXTURE_DIGEST": ORIGINAL_DIGEST,
                "FIXTURE_MEDIA": MEDIA,
                "FIXTURE_INDEX_MEDIA": INDEX,
                "GITHUB_OUTPUT": str(output),
                "ROUTES": str(config),
                "OWNER_ROUTES": json.dumps(owner_routes),
                **changes,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    return run_step, output


def test_workflow_shell_uses_recorded_attempt_and_read_only_observer(workflow_shell):
    run_step, output = workflow_shell
    jobs = yaml.safe_load((ROOT / ".github/workflows/acquire.yml").read_text())["jobs"]
    probe = next(
        step for step in jobs["acquire"]["steps"] if step.get("id") == "isolation"
    )
    readback = jobs["readback"]["steps"][-1]
    probe_routes = [
        *CHECKED_FIXTURE_ROUTES,
        (("GET", DISPOSABLE_PATH), 404),
        (("GET", f"repository:{A}:pull,push"), 200),
        (("PUT", DISPOSABLE_PATH), None),
        *CHECKED_FIXTURE_ROUTES,
        (("GET", DISPOSABLE_PATH), 404),
    ]

    result = run_step(probe, probe_routes)
    assert result.returncode == 1, result.stderr
    assert "manifest PUT response unavailable" in result.stdout
    assert TOKEN not in result.stdout + result.stderr
    recorded_attempt = output.read_text().strip().removeprefix("attempt=")
    assert recorded_attempt == "2"
    for status, exit_code, diagnostic in [(404, 0, "absent"), (200, 1, "is present")]:
        result = run_step(
            readback,
            [*CHECKED_FIXTURE_ROUTES, (("GET", DISPOSABLE_PATH), status)],
            GITHUB_RUN_ATTEMPT="9",
            PROBE_ATTEMPT=recorded_attempt,
        )
        assert result.returncode == exit_code, result.stderr
        assert diagnostic in result.stdout + result.stderr


def test_workflow_shell_accepts_only_verified_owner_controls(workflow_shell):
    run_step, output = workflow_shell
    jobs = yaml.safe_load((ROOT / ".github/workflows/acquire.yml").read_text())["jobs"]
    probe = next(
        step for step in jobs["acquire"]["steps"] if step.get("id") == "isolation"
    )
    tenant_a_routes = [
        *CHECKED_FIXTURE_ROUTES,
        (("GET", DISPOSABLE_PATH), 404),
        (("GET", f"repository:{A}:pull,push"), 200),
        (("PUT", DISPOSABLE_PATH), 403),
        *CHECKED_FIXTURE_ROUTES,
        (("GET", DISPOSABLE_PATH), 404),
    ]
    masked_routes = [
        route
        for package, digest in B.items()
        for route in [
            (("GET", f"repository:{package}:pull"), 200),
            (("GET", f"/v2/{package}/manifests/{digest}"), 404),
        ]
    ]
    denied_routes = [(("GET", f"repository:{package}:pull"), 403) for package in B]
    owner = OwnerActions()
    owner_run_route = (
        f"{OWNER_REPOSITORY}/actions/workflows/445728614/runs",
        {"total_count": 1, "workflow_runs": owner.runs},
    )
    for jobs, tenant_b_routes, exit_code, diagnostic in [
        (owner.jobs, masked_routes, 0, "authorized digest reads verified"),
        (owner.jobs, denied_routes, 0, "token exchange denied (HTTP 403)"),
        (owner.jobs[:1], [], 1, "no successful Infrastructure readback job"),
    ]:
        output.write_text("")
        result = run_step(
            probe,
            [*tenant_a_routes, *tenant_b_routes],
            [
                owner_run_route,
                (
                    f"{OWNER_REPOSITORY}/actions/runs/{OWNER_RUN}/attempts/1/jobs",
                    {"total_count": len(jobs), "jobs": jobs},
                ),
            ],
        )
        assert result.returncode == exit_code, result.stderr
        assert diagnostic in result.stdout
