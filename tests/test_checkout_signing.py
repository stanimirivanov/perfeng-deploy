"""Exercise the steps of the sign-only workflow without dispatch or signing."""

import base64
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((REPO / ".github/workflows/publish.yml").read_text())
JOBS = WORKFLOW["jobs"]
CHECK = REPO / ".github/actions/check-reviewed-statement"
SERVICE_PINS = "./.github/actions/check-signing-service-pins"
FIXTURE = Path(__file__).parent / "fixtures/checkout-signing"
SOURCE = WORKFLOW["env"]["REVIEWED_SOURCE"]
FIXTURE_SIGNER = (
    "https://github.com/github/artifact-attestations-workflows/.github/workflows/"
    "attest.yml@09b495c3f12c7881b3cc17209a327792065c1a1d"
)
FIXTURE_SHA = "95baf27389e83e6a5c48f42e190d48d7abcea19e"
OPERATIONS_REFERENCE = "6ae3823617b5a160a23ad2acfd7f5e20d5f98fd8"


def step(job, name):
    return next(s for s in JOBS[job]["steps"] if s.get("name") == name)["run"]


def execute(command, cwd, **env):
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", command],
        cwd=cwd,
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(cwd),
            "GITHUB_WORKSPACE": str(REPO),
            "RUNNER_TEMP": str(cwd),
            **env,
        },
        capture_output=True,
        text=True,
        timeout=30,
    )


def stage_signing_inputs(runner, checkout=REPO):
    action = yaml.safe_load((REPO / SERVICE_PINS / "action.yml").read_text())
    (check,) = action["runs"]["steps"]
    return execute(
        check["run"],
        runner,
        GITHUB_WORKSPACE=str(checkout),
        GITHUB_STEP_SUMMARY=str(runner / "summary"),
    )


def test_sign_only_is_exclusive_and_first_attempt_only():
    guard = (
        "github.repository == 'stanimirivanov/perfeng-deploy' && "
        "github.ref == 'refs/heads/main' && github.ref_protected && "
        "inputs.sign_only && !inputs.reproduce_only && github.run_attempt == '1'"
    )
    for job in ("prepare-signing", "sign"):
        assert JOBS[job]["if"] == guard
        checkout = JOBS[job]["steps"][0]["with"]
        assert checkout["ref"] == "${{ github.sha }}"
        assert checkout["persist-credentials"] is False
    assert JOBS["sign"]["needs"] == "prepare-signing"
    assert JOBS["sign"]["environment"] == "checkout-signing"
    read = {"contents": "read", "actions": "read"}
    assert WORKFLOW["permissions"] == {}
    assert JOBS["prepare-signing"]["permissions"] == read
    assert JOBS["sign"]["permissions"] == {**read, "id-token": "write"}
    assert (
        WORKFLOW[True]["workflow_dispatch"]["inputs"]["sign_only"]["default"] is False
    )


@pytest.mark.parametrize("change", ["valid", "missing", "bypass", "wrong", "open"])
def test_environment_must_require_the_enrolled_operator(tmp_path, change):
    protection = {
        "name": "checkout-signing",
        "id": 123,
        "can_admins_bypass": change == "bypass",
        "deployment_branch_policy": {"protected_branches": change != "open"},
        "protection_rules": [
            {
                "type": "required_reviewers",
                "prevent_self_review": False,
                "reviewers": [
                    {
                        "type": "User",
                        "reviewer": {"id": 1 if change == "wrong" else 9111727},
                    }
                ],
            }
        ],
    }
    output = tmp_path / "output"
    response = tmp_path / "response"
    response.write_text(json.dumps({} if change == "missing" else protection))
    result = execute(
        "gh() { cat response; }\n"
        + step("prepare-signing", "Require existing Operations review protections"),
        tmp_path,
        GITHUB_REPOSITORY="stanimirivanov/perfeng-deploy",
        GITHUB_OUTPUT=str(output),
    )
    assert (result.returncode == 0) == (change == "valid")
    assert output.exists() == (change == "valid")


@pytest.mark.parametrize(
    "user,state,environment,ok",
    [
        (9111727, "approved", 123, True),
        (9111727, "approved", 124, False),
        (9111727, "rejected", 123, False),
        (1, "approved", 123, False),
    ],
)
def test_operations_approval(tmp_path, user, state, environment, ok):
    (tmp_path / "response").write_text(
        json.dumps(
            [
                {
                    "user": {"id": user},
                    "state": state,
                    "environments": [{"id": environment}],
                }
            ]
        )
    )
    result = execute(
        'gh() { test "$2" = "repos/repo/actions/runs/99/approvals" && cat response; }\n'
        + step("sign", "Confirm Operations approved this run and Environment"),
        tmp_path,
        GITHUB_REPOSITORY="repo",
        GITHUB_RUN_ID="99",
        GITHUB_RUN_ATTEMPT="1",
        ENV_ID="123",
    )
    assert (result.returncode == 0) == ok


@pytest.mark.parametrize(
    "change", ["valid", "source", "package", "descriptor", "whitespace"]
)
def test_signer_rechecks_subject_and_exact_bytes(tmp_path, change):
    descriptor = b"independent fixture descriptor"
    digest = hashlib.sha256(descriptor).hexdigest()
    package = WORKFLOW["env"]["REVIEWED_PACKAGE"]
    statement = json.dumps(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"name": package, "digest": {"sha256": digest}}],
            "predicate": {
                "buildDefinition": {
                    "resolvedDependencies": [
                        {
                            "uri": "https://github.com/stanimirivanov/perfeng-deploy.git",
                            "digest": {"gitCommit": SOURCE},
                        }
                    ]
                }
            },
        }
    ).encode()
    (tmp_path / "reviewed.sha256").write_text(
        f"{digest}  descriptor.json\n{hashlib.sha256(statement).hexdigest()}  statement.json\n"
    )
    restore = execute(
        step("sign", "Restore reviewed bytes"),
        tmp_path,
        DESCRIPTOR=base64.b64encode(
            descriptor + (b"!" if change == "descriptor" else b"")
        ).decode(),
        STATEMENT=base64.b64encode(
            statement + (b" " if change == "whitespace" else b"")
        ).decode(),
    )
    assert restore.returncode == 0
    check = yaml.safe_load((CHECK / "action.yml").read_text())["runs"]["steps"][0][
        "run"
    ]
    result = execute(
        check,
        tmp_path,
        GITHUB_ACTION_PATH=str(tmp_path),
        REVIEWED_SOURCE="0" * 40 if change == "source" else SOURCE,
        REVIEWED_PACKAGE="elsewhere" if change == "package" else package,
    )
    assert (result.returncode == 0) == (change == "valid")


@pytest.mark.parametrize(
    "change",
    [
        None,
        ".github/actions/stage-render-tools/action.yml",
        "uv.lock",
        "pyproject.toml",
    ],
)
def test_tool_drift_refused_even_when_rendered_bytes_could_match(tmp_path, change):
    subprocess.run(
        ["git", "clone", "-q", "--shared", "--no-checkout", str(REPO), str(tmp_path)],
        check=True,
    )
    # The workflow pins the current wrapper and compares the build inputs
    # against the separately reviewed source commit.
    subprocess.run(
        [
            "git",
            "checkout",
            "-q",
            "HEAD",
            "--",
            ".github/actions/build-candidate/action.yml",
        ],
        cwd=tmp_path,
        check=True,
    )
    subprocess.run(
        [
            "git",
            "checkout",
            "-q",
            SOURCE,
            "--",
            ".github/actions/stage-render-tools",
            ".github/actions/stage-oras",
            "uv.lock",
            "pyproject.toml",
        ],
        cwd=tmp_path,
        check=True,
    )
    if change:
        with (tmp_path / change).open("a") as out:
            out.write("# changed reviewed input\n")
    check = step("prepare-signing", "Check reviewed build and tool pins")
    result = execute(check, tmp_path, REVIEWED_SOURCE=SOURCE)
    assert result.returncode == int(change is not None), result.stdout + result.stderr
    if change:
        assert f"diff --git a/{change} b/{change}" in result.stdout


@pytest.mark.parametrize(
    "candidate_state", ["reviewed", "coordinated-edit", "no-history"]
)
def test_signing_jobs_require_operations_reviewed_inputs(tmp_path, candidate_state):
    candidate = tmp_path / "checkout"
    clone = (
        ["--depth", "1", REPO.as_uri()]
        if candidate_state == "no-history"
        else ["--shared", str(REPO)]
    )
    subprocess.run(
        ["git", "clone", "-q", *clone, str(candidate)],
        check=True,
    )
    if candidate_state == "coordinated-edit":
        inputs = candidate / "qualification/checkout-signing"
        names = ("signing-config.json", "trusted-root.json")
        for name in names:
            path = inputs / name
            path.write_bytes(path.read_bytes() + b"\n")
        with (inputs / "pins.sha256").open("w") as pins:
            subprocess.run(["sha256sum", *names], cwd=inputs, stdout=pins, check=True)
        # A check of the candidate's adjacent checksum list alone still succeeds.
        subprocess.run(
            ["sha256sum", "--strict", "-c", "pins.sha256"], cwd=inputs, check=True
        )
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "-qam",
                "Change signing inputs and adjacent pins together",
            ],
            cwd=candidate,
            check=True,
        )
    for job, outcome in (
        ("prepare-signing", "Present the signing request"),
        ("sign", "Sign the reviewed statement once"),
    ):
        steps = JOBS[job]["steps"]
        assert steps[0]["with"]["fetch-depth"] == 0
        outcome_index = next(
            i for i, item in enumerate(steps) if item.get("name") == outcome
        )
        assert any(item.get("uses") == SERVICE_PINS for item in steps[:outcome_index])
        runner = tmp_path / job
        runner.mkdir()
        result = stage_signing_inputs(runner, candidate)
        summary = runner / "summary"
        staged = runner / "checkout-signing-inputs"
        failure = {
            "coordinated-edit": "checkout signing inputs do not match the Operations reference",
            "no-history": "checkout signing Operations reference unavailable",
        }.get(candidate_state)
        assert (result.returncode == 0) == (failure is None), result.stderr
        if failure is None:
            assert OPERATIONS_REFERENCE in summary.read_text()
            for name in ("signing-config.json", "trusted-root.json"):
                assert (staged / name).read_bytes() == (
                    REPO / "qualification/checkout-signing" / name
                ).read_bytes()
        else:
            assert result.stderr.strip() == failure
            assert not summary.exists()
            assert not staged.exists()


def test_signer_consumes_verified_service_inputs(tmp_path):
    staged = stage_signing_inputs(tmp_path)
    assert staged.returncode == 0, staged.stderr
    # Check the real signing step's inputs without starting Cosign or requesting OIDC.
    signer = tmp_path / "inspect-signing-inputs"
    signer.write_text(
        """#!/usr/bin/env python3
import hashlib
from pathlib import Path
import sys

for flag, digest in (
    ("--trusted-root", "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66"),
    ("--signing-config", "9711a6d5375706957a4859af31c5866a4474f81f0544f9f4b76c9c4f4c8a539c"),
):
    path = Path(sys.argv[sys.argv.index(flag) + 1])
    assert path.resolve().parent == Path.cwd() / "checkout-signing-inputs"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
Path(sys.argv[sys.argv.index("--bundle") + 1]).write_text(
    '{"verificationMaterial":{"tlogEntries":[]}}'
)
"""
    )
    signer.chmod(0o700)
    result = execute(
        step("sign", "Sign the reviewed statement once"),
        tmp_path,
        GITHUB_WORKSPACE=str(tmp_path / "unavailable-candidate-path"),
        PERFENG_TEST_COSIGN=str(signer),
        GITHUB_STEP_SUMMARY=str(tmp_path / "summary"),
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.integration
@pytest.mark.parametrize(
    "change",
    [
        "valid",
        "sha",
        "issuer",
        "branch",
        "type",
        "payload",
        "predicate",
        "proof",
        "missing-legacy-rekor",
    ],
)
def test_offline_workflow_certificate_and_exact_envelope(tmp_path, change):
    cosign = os.environ.get("PERFENG_TEST_COSIGN")
    if not cosign:
        pytest.skip("CI stages checksum-pinned Cosign")
    bundle = json.loads((FIXTURE / "attestation.json").read_bytes())
    envelope = bundle["dsseEnvelope"]
    statement = base64.b64decode(envelope["payload"])
    if change == "predicate":
        item = json.loads(statement)
        item["predicateType"] = "https://example.invalid"
        statement = json.dumps(item).encode()
        envelope["payload"] = base64.b64encode(statement).decode()
    if change == "type":
        envelope["payloadType"] = "text/plain"
    if change == "proof":
        del bundle["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
    (tmp_path / "bundle.json").write_text(json.dumps(bundle))
    (tmp_path / "statement.json").write_bytes(
        statement + (b" " if change == "payload" else b"")
    )
    shutil.copyfile(FIXTURE / "subject.whl.fixture", tmp_path / "descriptor.json")
    staged = stage_signing_inputs(tmp_path)
    assert staged.returncode == 0, staged.stderr
    if change == "missing-legacy-rekor":
        path = tmp_path / "checkout-signing-inputs/trusted-root.json"
        root = json.loads(path.read_bytes())
        log_id = bundle["verificationMaterial"]["tlogEntries"][0]["logId"]["keyId"]
        root["tlogs"] = [
            log for log in root["tlogs"] if log["logId"]["keyId"] != log_id
        ]
        path.write_text(json.dumps(root))
    result = execute(
        step("sign", "Verify the exact proof offline"),
        tmp_path,
        PERFENG_TEST_COSIGN=cosign,
        GITHUB_SHA="0" * 40 if change == "sha" else FIXTURE_SHA,
        SIGNER=FIXTURE_SIGNER.replace(
            "@09b495c3f12c7881b3cc17209a327792065c1a1d", "@refs/heads/unprotected"
        )
        if change == "branch"
        else FIXTURE_SIGNER,
        EXPECTED_ISSUER="https://invalid.example"
        if change == "issuer"
        else "https://token.actions.githubusercontent.com",
    )
    assert (result.returncode == 0) == (change == "valid"), result.stderr
    if change == "missing-legacy-rekor":
        assert "failed to verify log inclusion" in result.stderr


def test_custody_failure_cannot_resign_or_upload_plaintext(tmp_path):
    steps = JOBS["sign"]["steps"]
    signing = next(
        i for i, s in enumerate(steps) if " attest-blob " in s.get("run", "")
    )
    (upload,) = [s for s in steps if "upload-artifact@" in s.get("uses", "")]
    assert "if" not in upload  # Actions' default success() condition
    assert upload["with"]["path"] == "${{ runner.temp }}/bundle.age"
    assert all(" attest-blob " not in s.get("run", "") for s in steps[signing + 1 :])
    assert JOBS["sign"]["if"].endswith("github.run_attempt == '1'")
    (tmp_path / "bundle.json").write_bytes(b"fixture unsigned in this test")
    tool = tmp_path / "age-tool"
    tool.mkdir()
    age = tool / "age"
    age.write_text("#!/bin/sh\nprintf partial\nexit 1\n")
    age.chmod(0o700)
    assert (
        execute(
            step("sign", "Encrypt the verified proof"), tmp_path, RECIPIENT="fixture"
        ).returncode
        != 0
    )
    assert not (tmp_path / "bundle.age").exists()
    assert execute(steps[-1]["run"], tmp_path).returncode == 0
    assert not list(tmp_path.glob("bundle.*"))


def test_rebuild_uses_the_reviewed_source_and_both_jobs_check_bytes():
    prepare = JOBS["prepare-signing"]["steps"]
    build = next(
        s for s in prepare if s.get("uses") == "./.github/actions/build-candidate"
    )
    assert build["with"] == {
        "source": "selected-release",
        "release_revision": "${{ env.REVIEWED_SOURCE }}",
    }
    for job in ("prepare-signing", "sign"):
        steps = JOBS[job]["steps"]
        check = next(
            i
            for i, s in enumerate(steps)
            if s.get("uses") == "./.github/actions/check-reviewed-statement"
        )
        outcome = (
            "Present the signing request"
            if job == "prepare-signing"
            else "Sign the reviewed statement once"
        )
        assert check < next(i for i, s in enumerate(steps) if s.get("name") == outcome)
    verify = next(
        s
        for s in JOBS["sign"]["steps"]
        if s.get("name") == "Verify the exact proof offline"
    )
    assert (
        verify["env"]["EXPECTED_ISSUER"]
        == "https://token.actions.githubusercontent.com"
    )
    assert verify["env"]["SIGNER"] == "https://github.com/${{ github.workflow_ref }}"


def test_lost_acknowledgement_cannot_reuse_first_approval(tmp_path):
    result = execute(
        step("sign", "Confirm Operations approved this run and Environment"),
        tmp_path,
        GITHUB_RUN_ATTEMPT="2",
        GITHUB_RUN_ID="99",
        GITHUB_REPOSITORY="repo",
        ENV_ID="123",
    )
    assert result.returncode != 0
    assert not result.stderr  # stopped before even requesting approval history


@pytest.mark.integration
def test_existing_ciphertext_restores_same_verified_proof_after_upload_ack_loss(
    tmp_path,
):
    age = shutil.which("age")
    keygen = shutil.which("age-keygen")
    cosign = os.environ.get("PERFENG_TEST_COSIGN")
    if not (age and keygen and cosign):
        pytest.skip("CI stages age and Cosign")
    key = tmp_path / "test-identity"
    subprocess.run([keygen, "-o", str(key)], check=True, capture_output=True)
    recipient = subprocess.check_output([keygen, "-y", str(key)], text=True).strip()
    tool = tmp_path / "age-tool"
    tool.mkdir()
    (tool / "age").symlink_to(age)
    original = (FIXTURE / "attestation.json").read_bytes()
    (tmp_path / "bundle.json").write_bytes(original)
    assert (
        execute(
            step("sign", "Encrypt the verified proof"), tmp_path, RECIPIENT=recipient
        ).returncode
        == 0
    )
    # The artifact service has received the ciphertext and the runner loses the reply.
    retained = tmp_path / "retained.age"
    shutil.copyfile(tmp_path / "bundle.age", retained)
    assert execute(JOBS["sign"]["steps"][-1]["run"], tmp_path).returncode == 0
    restored = subprocess.check_output([age, "-d", "-i", str(key), str(retained)])
    assert restored == original
    (tmp_path / "bundle.json").write_bytes(restored)
    (tmp_path / "statement.json").write_bytes(
        base64.b64decode(json.loads(original)["dsseEnvelope"]["payload"])
    )
    shutil.copyfile(FIXTURE / "subject.whl.fixture", tmp_path / "descriptor.json")
    staged = stage_signing_inputs(tmp_path)
    assert staged.returncode == 0, staged.stderr
    result = execute(
        step("sign", "Verify the exact proof offline"),
        tmp_path,
        PERFENG_TEST_COSIGN=cosign,
        GITHUB_SHA=FIXTURE_SHA,
        SIGNER=FIXTURE_SIGNER,
        EXPECTED_ISSUER="https://token.actions.githubusercontent.com",
    )
    assert result.returncode == 0, result.stderr
