"""Rehearse the pinned reporting input script against a disposable SeaweedFS."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

import pytest
import yaml


WEED = "chrislusf/seaweedfs@sha256:fc9f76fa993ad69966ffeb2f65d0318fcae39c6f8e20cf68ef7b3a5cb97769e5"
REVISION = "8678185529e58226663d6d253b19c9423fed6e4e"
PACKAGE = "local-kind-checkout-1.1.0"
POLICY = "policies/checkout-smoke.json"
KEY = "policies/checkout-api/1.0.0/performance-policy.json"
DIGEST = "e64925fbc0c95880be672687c123a182917d129bc472edff07cac3e1f699abf1"

SCRIPT = r"""
export AWS_DEFAULT_REGION=us-east-1 AWS_EC2_METADATA_DISABLED=true AWS_MAX_ATTEMPTS=1 AWS_PAGER=
export PERFENG_S3_ENDPOINT=http://127.0.0.1:8333 AWS_CONFIG_FILE=/tmp/awsconfig
printf '[default]\ns3 =\n    addressing_style = path\n' > "$AWS_CONFIG_FILE"
request() {
    role=$1
    shift
    AWS_ACCESS_KEY_ID="disposable-$role" AWS_SECRET_ACCESS_KEY="synthetic-$role" \
        aws --endpoint-url "$PERFENG_S3_ENDPOINT" --cli-connect-timeout 2 --cli-read-timeout 3 "$@"
}
must_fail() {
    expected=$1
    shift
    if "$@" >/tmp/stdout 2>/tmp/stderr; then
        printf 'Unexpectedly allowed call\n' >&2
        exit 1
    fi
    if ! grep -q "$expected" /tmp/stderr; then
        cat /tmp/stderr >&2
        exit 1
    fi
}
read_missing() {
    must_fail NoSuchKey request observer s3api get-object --bucket perfeng-artifacts \
        --key "$1" /tmp/missing
}
bucket=perfeng-artifacts
n=0
until request observer s3api list-buckets >/dev/null 2>/tmp/ready-errors; do
    n=$((n + 1))
    if [ "$n" -gt 15 ]; then cat /tmp/ready-errors >&2; exit 1; fi
    sleep 1
done
request observer s3api create-bucket --bucket "$bucket" >/dev/null
read_missing "$KEY"
must_fail NoSuchKey request reader s3api get-object --bucket "$bucket" \
    --key "$KEY" --range bytes=0-497 /tmp/reader-missing
printf 'unapproved bytes\n' > /tmp/foreign
must_fail AccessDenied request reader s3api put-object --bucket "$bucket" \
    --key "$KEY" --body /tmp/foreign
read_missing "$KEY"
must_fail AccessDenied request publisher s3api put-object --bucket "$bucket" \
    --key "$KEY-foreign" --body /tmp/foreign
read_missing "$KEY-foreign"
printf 'Checking the scoped publisher\n' >&2
request publisher s3api put-object --if-none-match '*' --bucket "$bucket" \
    --key "$KEY" --body /lab/policy.json --content-type application/json >/dev/null
must_fail PreconditionFailed request publisher s3api put-object --if-none-match '*' \
    --bucket "$bucket" --key "$KEY" --body /tmp/foreign
range=$(request reader s3api get-object --bucket "$bucket" --key "$KEY" \
    --range bytes=0-497 --query ContentRange --output text /tmp/ranged.json)
test "$range" = 'bytes 0-497/498'
test "$(wc -c </tmp/ranged.json)" -eq 498
printf '%s  %s\n' "$POLICY_SHA256" /tmp/ranged.json | sha256sum -c -
printf 'Checking the reporting Run upload control\n' >&2
request reader s3api put-object --bucket "$bucket" --key runs/disposable/result \
    --body /tmp/foreign >/dev/null
export AWS_ACCESS_KEY_ID=disposable-reader AWS_SECRET_ACCESS_KEY=synthetic-reader
export PERFENG_REPORT_CANDIDATE_ARTIFACT_ID=disposable-candidate
export PERFENG_REPORT_CANDIDATE_RUN_ID=disposable PERFENG_REPORT_CANDIDATE_KIND=raw
export PERFENG_REPORT_CANDIDATE_URI=s3://perfeng-artifacts/runs/disposable/result
export PERFENG_REPORT_CANDIDATE_SHA256=$(sha256sum /tmp/foreign | cut -d ' ' -f1)
export PERFENG_REPORT_CANDIDATE_SIZE_BYTES=$(wc -c </tmp/foreign | tr -d '[:space:]')
export PERFENG_REPORT_CANDIDATE_MEDIA_TYPE=application/json
export PERFENG_REPORT_CANDIDATE_FORMAT=synthetic
export PERFENG_REPORT_CANDIDATE_PATH=/tmp/staged/candidate.json
export PERFENG_REPORT_CANDIDATE_REFERENCE_PATH=/tmp/staged/candidate-ref.json
export PERFENG_REPORT_POLICY_ID=checkout-api PERFENG_REPORT_POLICY_VERSION=1.0.0
export PERFENG_REPORT_POLICY_SHA256="$POLICY_SHA256" PERFENG_REPORT_POLICY_PATH=/tmp/staged/policy.json
export PERFENG_REPORT_REFERENCE_COUNT=0
/bin/sh -euc "$(cat /lab/report-stage)"
test "$(base64 /tmp/staged/policy.json)" = "$(base64 /lab/policy.json)"
printf 'Restricted reporting read and exact policy bytes verified\n'
"""


def docker(*args, **kwargs):
    return subprocess.run(
        ["docker", *args], check=True, capture_output=True, timeout=120, **kwargs
    )


def package_bytes(checkout, path):
    return subprocess.check_output(
        ["git", "-C", str(checkout), "show", f"{REVISION}:{path}"]
    )


def reporting_package(tmp_path, checkout):
    package = f"packages/runtime-inputs/{PACKAGE}/files"
    raw = package_bytes(checkout, f"{package}/{POLICY}")
    assert raw == package_bytes(checkout, f"bundles/local-kind-checkout/1.1.0/{POLICY}")
    assert sha256(raw).hexdigest() == DIGEST and len(raw) == 498
    (tmp_path / "policy.json").write_bytes(raw)
    job = yaml.safe_load(package_bytes(checkout, f"{package}/jobs/reporting.yaml"))
    stage = next(
        c
        for c in job["spec"]["template"]["spec"]["initContainers"]
        if c["name"] == "stage-inputs"
    )
    refs = {
        e["valueFrom"]["secretKeyRef"]["name"]
        for e in stage["env"]
        if e["name"] in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")
    }
    assert refs == {"perfeng-s3-uploader-auth"}
    (tmp_path / "report-stage").write_text(stage["args"][0])
    return stage["image"]


def synthetic_auth(path):
    bucket = "arn:aws:s3:::perfeng-artifacts"
    grants = {
        "reader": [
            {
                "Action": "s3:GetObject",
                "Resource": [f"{bucket}/policies/*", f"{bucket}/runs/*"],
            },
            {"Action": "s3:PutObject", "Resource": f"{bucket}/runs/*"},
            {"Action": "s3:ListBucket", "Resource": bucket},
        ],
        "publisher": [{"Action": "s3:PutObject", "Resource": f"{bucket}/{KEY}"}],
    }
    identities = [
        {
            "name": role,
            "credentials": [
                {"accessKey": f"disposable-{role}", "secretKey": f"synthetic-{role}"}
            ],
            **(
                {"policyNames": [role]}
                if role != "observer"
                else {"actions": ["Admin", "Read", "Write", "List"]}
            ),
        }
        for role in (*grants, "observer")
    ]
    policies = [
        {
            "name": role,
            "content": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", **statement} for statement in statements
                    ],
                }
            ),
        }
        for role, statements in grants.items()
    ]
    path.write_text(json.dumps({"identities": identities, "policies": policies}))


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("PERFENG_POLICY_REPORTING_BUNDLE"),
    reason="requires the pinned Packaging Git checkout and cached lab container images",
)
def test_pinned_reporting_stage_reads_exact_policy_under_scoped_disposable_grant(
    tmp_path,
):
    image = reporting_package(
        tmp_path, Path(os.environ["PERFENG_POLICY_REPORTING_BUNDLE"])
    )
    synthetic_auth(tmp_path / "s3.json")
    fixture = str(tmp_path) + ":/lab:ro"
    backend = (
        docker(
            "run",
            "--pull=never",
            "-d",
            "--network",
            "none",
            "-v",
            fixture,
            WEED,
            "server",
            "-ip=127.0.0.1",
            "-ip.bind=127.0.0.1",
            "-s3",
            "-s3.config=/lab/s3.json",
            "-s3.port.iceberg=0",
            "-s3.port.lance=0",
        )
        .stdout.decode()
        .strip()
    )
    try:
        try:
            result = docker(
                "run",
                "--pull=never",
                "--rm",
                "--network",
                f"container:{backend}",
                "-v",
                fixture,
                "--entrypoint",
                "/bin/sh",
                "-e",
                f"KEY={KEY}",
                "-e",
                f"POLICY_SHA256={DIGEST}",
                image,
                "-euc",
                SCRIPT,
            )
        except subprocess.CalledProcessError as exc:
            pytest.fail(exc.stderr.decode(), pytrace=False)
        assert (
            b"Restricted reporting read and exact policy bytes verified"
            in result.stdout
        )
    finally:
        docker("rm", "-f", "-v", backend)
