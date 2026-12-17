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
POLICY_PATH = Path("qualification/checkout-signing/policy.json")
POLICY = json.loads((REPO / POLICY_PATH).read_bytes())
SOURCE = POLICY["release"]["source"]
TRUST = POLICY["trust"]
FIXTURE_SIGNER = (
    "https://github.com/github/artifact-attestations-workflows/.github/workflows/"
    "attest.yml@09b495c3f12c7881b3cc17209a327792065c1a1d"
)
FIXTURE_SHA = "95baf27389e83e6a5c48f42e190d48d7abcea19e"
OPERATIONS_REFERENCE = "6ae3823617b5a160a23ad2acfd7f5e20d5f98fd8"
SIGNING_INPUTS = Path("qualification/checkout-signing")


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


def stage_signing_inputs(runner, checkout=REPO, *, fixture_reference=None):
    action = yaml.safe_load((REPO / SERVICE_PINS / "action.yml").read_text())
    (check,) = action["runs"]["steps"]
    script = check["run"]
    return execute(
        script,
        runner,
        GITHUB_WORKSPACE=str(checkout),
        SERVICE_REVISION=fixture_reference or TRUST["serviceRevision"],
        GITHUB_STEP_SUMMARY=str(runner / "summary"),
    )


def reviewed_signing_input(name):
    return subprocess.check_output(
        [
            "git",
            "--no-replace-objects",
            "show",
            f"{OPERATIONS_REFERENCE}:{SIGNING_INPUTS / name}",
        ],
        cwd=REPO,
    )


def commit_fixture_signing_inputs(candidate):
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qam",
            "Change signing input fixture",
        ],
        cwd=candidate,
        check=True,
    )
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=candidate, text=True
    ).strip()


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


@pytest.mark.parametrize(
    "change",
    ["valid", "missing", "bypass", "wrong", "open", "recreated", "self-review"],
)
def test_environment_must_require_the_enrolled_operator(tmp_path, change):
    protection = {
        "name": "checkout-signing",
        "id": 124 if change == "recreated" else 123,
        "can_admins_bypass": change == "bypass",
        "deployment_branch_policy": {"protected_branches": change != "open"},
        "protection_rules": [
            {
                "type": "required_reviewers",
                "prevent_self_review": change == "self-review",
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
        REVIEWER_ID=str(TRUST["reviewer"]),
        SIGNING_ENV_ID="123",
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
        REVIEWER_ID=str(TRUST["reviewer"]),
        SIGNING_ENV_ID="123",
    )
    assert (result.returncode == 0) == ok


@pytest.mark.parametrize(
    "change", ["valid", "source", "package", "descriptor", "whitespace"]
)
def test_signer_rechecks_subject_and_exact_bytes(tmp_path, change):
    descriptor = b"independent fixture descriptor"
    digest = hashlib.sha256(descriptor).hexdigest()
    package = TRUST["package"]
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
        DESCRIPTOR_SHA256=digest,
        STATEMENT_SHA256=hashlib.sha256(statement).hexdigest(),
        REVIEWED_SOURCE="0" * 40 if change == "source" else SOURCE,
        REVIEWED_PACKAGE="elsewhere" if change == "package" else package,
    )
    assert (result.returncode == 0) == (change == "valid")


@pytest.mark.parametrize(
    "change",
    [
        None,
        ".github/actions/build-candidate/action.yml",
        ".github/actions/stage-render-tools/action.yml",
        ".github/actions/stage-preparation-policy/action.yml",
        "tools/preparation-policy/go.mod",
        "uv.lock",
        "pyproject.toml",
    ],
)
def test_tool_drift_refused_even_when_rendered_bytes_could_match(tmp_path, change):
    subprocess.run(
        ["git", "clone", "-q", "--shared", "--no-checkout", str(REPO), str(tmp_path)],
        check=True,
    )
    # Recreate the approved wrapper independently of subsequent CI changes.
    wrapper = tmp_path / ".github/actions/build-candidate/action.yml"
    wrapper.parent.mkdir(parents=True)
    wrapper.write_bytes(
        subprocess.check_output(
            ["git", "--no-replace-objects", "cat-file", "blob", TRUST["builderBlob"]],
            cwd=REPO,
            timeout=10,
        )
    )
    subprocess.run(
        [
            "git",
            "checkout",
            "-q",
            SOURCE,
            "--",
            ".github/actions/stage-render-tools",
            ".github/actions/stage-preparation-policy",
            "tools/preparation-policy",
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
    result = execute(
        check, tmp_path, REVIEWED_SOURCE=SOURCE, BUILDER_BLOB=TRUST["builderBlob"]
    )
    assert result.returncode == int(change is not None), result.stdout + result.stderr
    if change and tmp_path / change != wrapper:
        assert f"diff --git a/{change} b/{change}" in result.stdout


def edit_fixture_signing_inputs(candidate, *, replace_reference):
    inputs = candidate / SIGNING_INPUTS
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
    edited = commit_fixture_signing_inputs(candidate)
    if replace_reference:
        subprocess.run(
            ["git", "replace", OPERATIONS_REFERENCE, edited],
            cwd=candidate,
            check=True,
        )
        assert (
            subprocess.check_output(
                [
                    "git",
                    "show",
                    f"{OPERATIONS_REFERENCE}:{SIGNING_INPUTS / 'pins.sha256'}",
                ],
                cwd=candidate,
            )
            == (inputs / "pins.sha256").read_bytes()
        )


@pytest.mark.parametrize(
    "candidate_state",
    ["reviewed", "coordinated-edit", "replaced-reference", "no-history"],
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
    if candidate_state in {"coordinated-edit", "replaced-reference"}:
        edit_fixture_signing_inputs(
            candidate, replace_reference=candidate_state == "replaced-reference"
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
            "replaced-reference": "checkout signing inputs do not match the Operations reference",
            "no-history": "checkout signing Operations reference unavailable",
        }.get(candidate_state)
        assert (result.returncode == 0) == (failure is None), result.stderr
        if failure is None:
            assert OPERATIONS_REFERENCE in summary.read_text()
            for name in ("signing-config.json", "trusted-root.json"):
                assert (staged / name).read_bytes() == reviewed_signing_input(name)
        else:
            assert result.stderr.strip() == failure
            assert not summary.exists()
            assert not staged.exists()


@pytest.mark.parametrize("omitted", ["signing-config.json", "trusted-root.json"])
def test_signing_inputs_require_both_digests_in_the_reviewed_manifest(
    tmp_path, omitted
):
    candidate = tmp_path / "checkout"
    subprocess.run(
        ["git", "clone", "-q", "--shared", str(REPO), str(candidate)], check=True
    )
    inputs = candidate / SIGNING_INPUTS
    pins = inputs / "pins.sha256"
    pins.write_text(
        "".join(
            line
            for line in pins.read_text().splitlines(keepends=True)
            if line.split()[1] != omitted
        )
    )
    fixture_reference = commit_fixture_signing_inputs(candidate)
    omitted_input = inputs / omitted
    omitted_input.write_bytes(omitted_input.read_bytes() + b"\n")
    subprocess.run(
        ["sha256sum", "--strict", "-c", "pins.sha256"], cwd=inputs, check=True
    )
    result = stage_signing_inputs(
        tmp_path, candidate, fixture_reference=fixture_reference
    )
    assert result.returncode != 0
    assert (
        result.stderr.strip()
        == "checkout signing inputs do not match the Operations reference"
    )
    assert not (tmp_path / "summary").exists()
    assert not (tmp_path / "checkout-signing-inputs").exists()


def test_present_signing_request_uses_verified_inputs(tmp_path):
    candidate = tmp_path / "checkout"
    subprocess.run(
        ["git", "clone", "-q", "--shared", str(REPO), str(candidate)], check=True
    )
    staged = stage_signing_inputs(tmp_path, candidate)
    assert staged.returncode == 0, staged.stderr
    shutil.rmtree(candidate / SIGNING_INPUTS)
    reviewed = {
        "descriptor": b'{"fixture":"descriptor"}',
        "statement": b'{"fixture":"statement"}',
    }
    for name, raw in reviewed.items():
        (tmp_path / f"{name}.json").write_bytes(raw)
    package = TRUST["package"]
    output = tmp_path / "output"
    summary = tmp_path / "summary"
    result = execute(
        step("prepare-signing", "Present the signing request"),
        tmp_path,
        GITHUB_WORKSPACE=str(candidate),
        GITHUB_OUTPUT=str(output),
        GITHUB_STEP_SUMMARY=str(summary),
        GITHUB_SHA=FIXTURE_SHA,
        GITHUB_RUN_ID="99",
        GITHUB_RUN_ATTEMPT="1",
        REVIEWED_SOURCE=SOURCE,
        REVIEWED_PACKAGE=package,
    )
    assert result.returncode == 0, result.stderr
    outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert {
        name: base64.b64decode(raw, validate=True) for name, raw in outputs.items()
    } == reviewed
    assert summary.read_text().splitlines() == [
        f"Operations signing input reference: {OPERATIONS_REFERENCE}",
        "Approve one public Sigstore signing on run 99 attempt 1.",
        f"Signing workflow commit {FIXTURE_SHA}. Source {SOURCE}. Package {package}.",
        *(
            f"{hashlib.sha256(raw).hexdigest()}  {name}.json"
            for name, raw in reviewed.items()
        ),
        *(
            f"{digest}  checkout-signing-inputs/{name}"
            for digest, name in (
                line.split()
                for line in reviewed_signing_input("pins.sha256").decode().splitlines()
            )
        ),
    ]


def test_signer_consumes_verified_service_inputs(tmp_path):
    staged = stage_signing_inputs(tmp_path)
    assert staged.returncode == 0, staged.stderr
    # Check the real signing step's inputs without starting Cosign or requesting OIDC.
    signer = tmp_path / "inspect-signing-inputs"
    signer.write_text(
        """#!/usr/bin/env python3
import json
from pathlib import Path
import sys

Path("signer-inputs.json").write_text(json.dumps({
    flag: sys.argv[sys.argv.index(flag) + 1]
    for flag in ("--trusted-root", "--signing-config")
}))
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
        REVIEW_BY="2099-01-01",
        GITHUB_STEP_SUMMARY=str(tmp_path / "summary"),
    )
    assert result.returncode == 0, result.stderr
    actual = json.loads((tmp_path / "signer-inputs.json").read_text())
    for flag, name in (
        ("--trusted-root", "trusted-root.json"),
        ("--signing-config", "signing-config.json"),
    ):
        path = (tmp_path / actual[flag]).resolve()
        assert path == tmp_path / "checkout-signing-inputs" / name
        assert path.read_bytes() == reviewed_signing_input(name)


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
    actions = [step.get("uses", step.get("name")) for step in prepare]
    assert (
        actions.index("Check reviewed build and tool pins")
        < actions.index("./.github/actions/stage-preparation-policy")
        < actions.index("./.github/actions/build-candidate")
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
        REVIEWER_ID=str(TRUST["reviewer"]),
        SIGNING_ENV_ID="123",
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


def test_signing_requires_independent_revision_before_local_actions(tmp_path):
    steps = JOBS["sign"]["steps"]
    anchor = steps[1]
    assert anchor["name"] == "Require the Operations signing revision"
    assert anchor["env"] == {
        "OPERATIONS_REVISION": "${{ secrets.CHECKOUT_SIGNING_REVISION }}"
    }
    assert "!inputs.sign_only" in JOBS["publish"]["if"]
    assert JOBS["publish"]["environment"] == "release-publisher"
    assert "PERFENG_GHCR_PUBLICATION_QUALIFIED" in str(JOBS["publish"]["steps"][0])
    assert not any(
        "revision" in k for k in WORKFLOW[True]["workflow_dispatch"]["inputs"]
    )
    assert execute(
        anchor["run"],
        tmp_path,
        OPERATIONS_REVISION="",
        GITHUB_SHA="a" * 40,
        GITHUB_WORKFLOW_SHA="a" * 40,
    ).returncode


def test_new_bootstrap_cannot_reuse_approved_builder():
    result = execute(
        step("prepare-signing", "Check reviewed build and tool pins"),
        REPO,
        REVIEWED_SOURCE=SOURCE,
        BUILDER_BLOB=TRUST["builderBlob"],
    )
    assert result.returncode == 1 and not result.stdout
