"""Exercise the real sign-only revision gate and policy without OIDC or a signer."""

import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
POLICY = Path("qualification/checkout-signing/policy.json")
WORKFLOW = Path(".github/workflows/publish.yml")
LOAD = "./.github/actions/load-checkout-signing-policy"
JOBS = yaml.safe_load((ROOT / WORKFLOW).read_text())["jobs"]
SIGN = JOBS["sign"]["steps"]
REF = "stanimirivanov/perfeng-deploy/.github/workflows/publish.yml@refs/heads/main"


def git(root, *args):
    return subprocess.check_output(
        [
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            *args,
        ],
        cwd=root,
        text=True,
        timeout=10,
    ).strip()


@pytest.fixture
def reviewed(tmp_path):
    git(tmp_path, "init", "-q")
    for path in (POLICY, WORKFLOW, Path(LOAD) / "action.yml"):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_bytes((ROOT / path).read_bytes())
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "Reviewed fixture")
    return git(tmp_path, "rev-parse", "HEAD")


def run_gate(root, anchor, *, workflow=REF, day="2027-01-09", workflow_sha=None):
    head = git(root, "rev-parse", "HEAD")
    (load,) = yaml.safe_load((root / LOAD / "action.yml").read_text())["runs"]["steps"]
    gate = SIGN[1]["run"]
    assert SIGN[2]["uses"] == JOBS["prepare-signing"]["steps"][1]["uses"] == LOAD
    # The marker is the first possible use of loaded settings, before any signer.
    result = subprocess.run(
        [
            "bash",
            "-euo",
            "pipefail",
            "-c",
            'date() { echo "$DAY"; }\n' + gate + load["run"] + "\ntouch passed",
        ],
        cwd=root,
        env={
            "PATH": os.environ["PATH"],
            "DAY": day,
            "OPERATIONS_REVISION": anchor,
            "GITHUB_WORKFLOW_REF": workflow,
            "GITHUB_REPOSITORY": "stanimirivanov/perfeng-deploy",
            "GITHUB_SHA": head,
            "GITHUB_WORKFLOW_SHA": workflow_sha or head,
            "GITHUB_ENV": str(root / "env"),
        },
        timeout=10,
        capture_output=True,
    )
    assert (root / "passed").exists() == (result.returncode == 0)
    return result.returncode == 0


def test_reviewed_policy_reaches_byte_checks(tmp_path, reviewed):
    assert run_gate(tmp_path, reviewed)
    pins = dict(
        line.split("=", 1) for line in (tmp_path / "env").read_text().splitlines()
    )
    policy = json.loads((tmp_path / POLICY).read_bytes())
    release, trust = policy["release"], policy["trust"]
    assert pins == {
        "REVIEW_BY": "2027-01-09",
        "SIGNING_ENV_ID": str(trust["environmentId"]),
        "REVIEWER_ID": str(trust["reviewer"]),
        "REVIEWED_SOURCE": release["source"],
        "REVIEWED_PACKAGE": trust["package"],
        "DESCRIPTOR_SHA256": release["descriptor"],
        "STATEMENT_SHA256": release["statement"],
        "SERVICE_REVISION": trust["serviceRevision"],
        "RECIPIENT_SHA256": trust["recipientSha256"],
        "BUILDER_BLOB": trust["builderBlob"],
    }


@pytest.mark.parametrize(
    "field",
    [
        "source",
        "descriptor",
        "statement",
        "package",
        "reviewer",
        "environmentId",
        "serviceRevision",
        "recipientSha256",
        "workflow",
        "builderBlob",
        "reviewBy",
        "workflow-file",
    ],
)
def test_candidate_cannot_authorize_its_own_pins(tmp_path, reviewed, field):
    path = tmp_path / POLICY
    data = json.loads(path.read_bytes())
    if field == "workflow-file":
        with (tmp_path / WORKFLOW).open("a") as out:
            out.write("# changed workflow\n")
    else:
        section = data["release"] if field in data["release"] else data["trust"]
        old = section[field]
        section[field] = old + 1 if isinstance(old, int) else "a" * len(old)
        if field == "reviewBy":
            section[field] = "2099-12-31"
        path.write_text(json.dumps(data, indent=2) + "\n")
    git(tmp_path, "commit", "-qam", "Candidate claims approval")
    assert not run_gate(tmp_path, reviewed)
    assert not (tmp_path / "env").exists()


@pytest.mark.parametrize(
    "change",
    [
        "expired",
        "wrong-path",
        "wrong-sha",
        "dirty",
        "malformed",
        "namespace",
        "duplicate",
    ],
)
def test_policy_refusals(tmp_path, reviewed, change):
    args = {}
    if change == "expired":
        args["day"] = "2027-01-10"
    elif change == "wrong-path":
        args["workflow"] = REF.replace("publish", "other")
    elif change == "wrong-sha":
        args["workflow_sha"] = "b" * 40
    else:
        path = tmp_path / POLICY
        data = json.loads(path.read_bytes())
        if change == "namespace":
            data["trust"]["package"] = "ghcr.io/other/releases"
        elif change != "duplicate":
            data["release"]["source"] = "a" * 40 + "\nREVIEWER_ID=1"
        path.write_text(json.dumps(data, indent=2) + "\n")
        if change == "duplicate":
            path.write_text(
                path.read_text().replace('"trust": {', '"trust": {}, "trust": {')
            )
        if change != "dirty":
            git(tmp_path, "commit", "-qam", "Invalid fixture")
            reviewed = git(tmp_path, "rev-parse", "HEAD")
    assert not run_gate(tmp_path, reviewed, **args)


@pytest.mark.parametrize("matches", [True, False])
def test_recipient_checked_before_age(tmp_path, matches):
    custody = next(
        step for step in SIGN if step["name"] == "Check custody before signing"
    )
    tool = tmp_path / "age-tool/age"
    tool.parent.mkdir()
    tool.write_text("#!/bin/sh\ntouch called\n")
    tool.chmod(0o700)
    result = subprocess.run(
        ["bash", "-c", custody["run"]],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "RUNNER_TEMP": str(tmp_path),
            "RECIPIENT": "expected" if matches else "other",
            "RECIPIENT_SHA256": hashlib.sha256(b"expected").hexdigest(),
        },
        timeout=10,
    )
    assert (result.returncode == 0) == (tmp_path / "called").exists() == matches


def test_expiry_between_review_and_signing(tmp_path):
    sign = next(s for s in SIGN if s["name"] == "Sign the reviewed statement once")
    result = subprocess.run(
        [
            "bash",
            "-c",
            "date() { echo 2027-01-10; }\ncosign() { touch attempted; }\n"
            + sign["run"],
        ],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "RUNNER_TEMP": str(tmp_path),
            "REVIEW_BY": "2027-01-09",
            "PERFENG_TEST_COSIGN": "cosign",
        },
        timeout=10,
    )
    assert result.returncode == 1
    assert not (tmp_path / "attempted").exists()
