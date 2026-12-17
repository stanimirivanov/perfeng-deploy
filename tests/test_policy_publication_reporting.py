"""Rehearse the pinned reporting input script against a disposable SeaweedFS."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

import pytest
import yaml

from storage.delivery import client_pair
from policy_publication_lab import main
from policy_publication_wire import PATH, SeaweedFS, s3_server
from test_policy_publication import lab_inputs, policy_release, restart
from test_policy_publication import policy_observer as policy_observer
from test_policy_publication import retained_checkout as retained_checkout


WEED = "chrislusf/seaweedfs@sha256:f26673b1a6c7545d8b68f70513ebe07b71d2c5d1173357039e5b679bcb5ea168"
REVISION = "5a57925f573977500c7ff9c21c51f921efdf325d"
PACKAGE = "packages/runtime-inputs/local-kind-checkout-1.1.1/files"
POLICY = "policies/checkout-smoke.json"
KEY = "policies/checkout-api/1.0.0/performance-policy.json"
DIGEST = "e64925fbc0c95880be672687c123a182917d129bc472edff07cac3e1f699abf1"

COMMON = r"""
export AWS_DEFAULT_REGION=us-east-1 AWS_EC2_METADATA_DISABLED=true AWS_MAX_ATTEMPTS=1 AWS_PAGER=
export PERFENG_S3_ENDPOINT=http://127.0.0.1:8333 AWS_CONFIG_FILE=/tmp/awsconfig
printf '[default]\ns3 =\n    addressing_style = path\n' > "$AWS_CONFIG_FILE"
credentials() {
    access=fixture-$1
    secret=disposable-$1-secret
    case "$1" in
      reader) access=${access_reader:-$access}; secret=${secret_reader:-$secret} ;;
      reader-v2) access=$access_reader_v2; secret=$secret_reader_v2 ;;
      runtime) access=$access_runtime; secret=$secret_runtime ;;
    esac
}
request() {
    role=$1
    shift
    credentials "$role"
    AWS_ACCESS_KEY_ID="$access" AWS_SECRET_ACCESS_KEY="$secret" \
        aws --endpoint-url "$PERFENG_S3_ENDPOINT" --cli-connect-timeout 2 --cli-read-timeout "${read_timeout:-3}" "$@"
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
printf 'unapproved bytes\n' > /tmp/foreign
"""

BEFORE_PUBLICATION = r"""
n=0
until request observer s3api list-buckets >/dev/null 2>/tmp/ready-errors; do
    n=$((n + 1))
    if [ "$n" -gt 15 ]; then cat /tmp/ready-errors >&2; exit 1; fi
    sleep 1
done
request observer s3api create-bucket --bucket "$bucket" >/dev/null
must_fail NoSuchKey request reader s3api get-object --bucket "$bucket" \
    --key "$KEY" --range bytes=0-497 /tmp/reader-missing
"""

SCOPED_WRITE_CONTROLS = r"""
read_missing "$KEY"
must_fail AccessDenied request reader s3api put-object --bucket "$bucket" \
    --key "$KEY" --body /tmp/foreign
read_missing "$KEY"
must_fail AccessDenied request writer s3api put-object --bucket "$bucket" \
    --key "$KEY-foreign" --body /tmp/foreign
read_missing "$KEY-foreign"
"""

AFTER_PUBLICATION = r"""
must_fail PreconditionFailed request writer s3api put-object --if-none-match '*' \
    --bucket "$bucket" --key "$KEY" --body /tmp/foreign
range=$(request reader s3api get-object --bucket "$bucket" --key "$KEY" \
    --range bytes=0-497 --query ContentRange --output text /tmp/ranged.json)
test "$range" = 'bytes 0-497/498'
test "$(wc -c </tmp/ranged.json)" -eq 498
printf '%s  %s\n' "$POLICY_SHA256" /tmp/ranged.json | sha256sum -c -
"""

REPORT_POLICY = r"""
role=${reporting_role:-reader}
printf 'Checking the reporting Run upload control\n' >&2
request "$role" s3api put-object --bucket "$bucket" --key runs/disposable/result \
    --body /tmp/foreign >/dev/null
credentials "$role"
export AWS_ACCESS_KEY_ID="$access" AWS_SECRET_ACCESS_KEY="$secret"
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
        ["git", "-C", str(checkout), "show", f"{REVISION}:{path}"], timeout=15
    )


def pinned_policy_release():
    checkout = Path(os.environ["PERFENG_POLICY_REPORTING_BUNDLE"])
    return policy_release(package_bytes(checkout, f"{PACKAGE}/{POLICY}"))


def pytest_generate_tests(metafunc):
    if "retained_checkout" in metafunc.fixturenames:
        metafunc.parametrize(
            "retained_checkout", [pinned_policy_release], indirect=True
        )


def reporting_package(tmp_path, checkout):
    raw = package_bytes(checkout, f"{PACKAGE}/{POLICY}")
    assert raw == package_bytes(checkout, f"bundles/local-kind-checkout/1.1.1/{POLICY}")
    assert sha256(raw).hexdigest() == DIGEST and len(raw) == 498
    (tmp_path / "policy.json").write_bytes(raw)
    raw_job = package_bytes(checkout, f"{PACKAGE}/jobs/reporting.yaml")
    assert (
        sha256(raw_job).hexdigest()
        == "4acb57e5a0fafcbfca360ba85b43a20b8bdc57d3098f5dff1922614a3bac2395"
    )
    job = yaml.safe_load(raw_job)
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
        "writer": [{"Action": "s3:PutObject", "Resource": f"{bucket}/{KEY}"}],
    }
    identities = [
        {
            "name": role,
            "credentials": [
                {
                    "accessKey": f"fixture-{role}",
                    "secretKey": f"disposable-{role}-secret",
                }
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


def start_backend(assets, socket_dir):
    return (
        docker(
            "run",
            "--pull=never",
            "-d",
            "--network",
            "none",
            "-v",
            f"{assets}:/lab:ro",
            "-v",
            f"{socket_dir}:/socket",
            WEED,
            "server",
            "-ip=127.0.0.1",
            "-ip.bind=127.0.0.1",
            "-s3",
            "-s3.config=/lab/s3.json",
            "-s3.localSocket=/socket/s3.sock",
            "-s3.port.iceberg=0",
            "-s3.port.lance=0",
        )
        .stdout.decode()
        .strip()
    )


def reporting_cli(backend, assets, image, script):
    env = []
    if (assets.parent / "s3-v1.json").exists():
        for role in ("reader", "runtime", "reader-v2"):
            if role not in script:
                continue
            pair = client_pair(assets.parent, role)
            suffix = role.replace("-", "_")
            env.extend(
                [
                    "-e",
                    f"access_{suffix}=" + pair["accessKey"],
                    "-e",
                    f"secret_{suffix}=" + pair["secretKey"],
                ]
            )
    try:
        return docker(
            "run",
            *env,
            "--pull=never",
            "--rm",
            "--network",
            f"container:{backend}",
            "-v",
            f"{assets}:/lab:ro",
            "--entrypoint",
            "/bin/sh",
            "-e",
            f"KEY={KEY}",
            "-e",
            f"POLICY_SHA256={DIGEST}",
            image,
            "-euc",
            COMMON + script,
        ).stdout
    except subprocess.CalledProcessError as exc:
        pytest.fail(exc.stderr.decode(), pytrace=False)


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("PERFENG_POLICY_REPORTING_BUNDLE"),
    reason="requires the pinned Packaging Git checkout and cached lab container images",
)
def test_pinned_reporting_stage_reads_exact_policy_under_scoped_disposable_grant(
    tmp_path,
    capsys,
    retained_checkout,
    policy_observer,
):
    assets = tmp_path / "assets"
    assets.mkdir()
    socket_dir = tmp_path / "socket"
    socket_dir.mkdir(mode=0o700)
    image = reporting_package(
        assets, Path(os.environ["PERFENG_POLICY_REPORTING_BUNDLE"])
    )
    synthetic_auth(assets / "s3.json")
    backend = start_backend(assets, socket_dir)
    try:
        reporting_cli(
            backend, assets, image, BEFORE_PUBLICATION + SCOPED_WRITE_CONTROLS
        )
        publish_and_resume(
            tmp_path, backend, capsys, retained_checkout, policy_observer
        )
        output = reporting_cli(
            backend, assets, image, AFTER_PUBLICATION + REPORT_POLICY
        )
        assert b"Restricted reporting read and exact policy bytes verified" in output
    finally:
        docker("rm", "-f", "-v", backend)


def publish_and_resume(tmp_path, backend, capsys, retained_checkout, policy_observer):
    docker("exec", backend, "chmod", "a+w", "/socket/s3.sock")
    store = SeaweedFS(tmp_path / "socket/s3.sock")
    with s3_server(tmp_path, store) as (endpoint, cert):
        inputs = lab_inputs(
            tmp_path, retained_checkout, policy_observer, endpoint, cert
        )
        if (tmp_path / "s3-v1.json").exists():
            for role in ("reader", "writer"):
                pair = client_pair(tmp_path, role)
                (tmp_path / role).write_text(
                    "[default]\naws_access_key_id="
                    + pair["accessKey"]
                    + "\naws_secret_access_key="
                    + pair["secretKey"]
                    + "\n"
                )
        status = main([*inputs, "--submit", str(tmp_path / "writer")])
        captured = capsys.readouterr()
        assert status == 1, (captured.err, store.calls)
        assert "policy PUT acknowledgement unavailable" in captured.err
        (tmp_path / "writer").unlink()
        cold = tmp_path / "cold"
        cold.mkdir()
        verdict = restart(inputs, cold, tmp_path)
        assert verdict["contentDigest"] == f"sha256:{DIGEST}"
        assert verdict["sizeBytes"] == 498
        assert verdict["range"] == "bytes 0-497/498"
        assert store.calls == [
            ("GET", PATH, 404),
            ("PUT", PATH, 200),
            ("GET", PATH, 206),
        ]
