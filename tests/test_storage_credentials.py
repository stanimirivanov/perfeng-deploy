"""Exercise the pinned native bucket bootstrap in a disposable storage fixture."""

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from time import monotonic, sleep

import pytest

from handoff.release import verify
from test_policy_publication_reporting import (
    AFTER_PUBLICATION,
    REPORT_POLICY,
    pinned_policy_release,
    policy_observer as policy_observer,
    publish_and_resume,
    reporting_cli,
    reporting_package,
    retained_checkout as retained_checkout,
    synthetic_auth,
    docker,
)


PINNED_MEMBERS = frozenset(
    (
        "c252ad59b7414cdcbf36136aa1f2550cc30de166540d07be0c37cbc7172f49c1",  # server
        "537dd14797dcd87da5a23f8273bc7d9d81d621ea9ad56c5362391f1814e98211",  # proxy
        "7164ce84983756a782e37d4755b780b6e93a2a7786270fc08b35a55001a55489",  # scripts
        "354a98750401a2d23b7919850328be4a78dca6d6558f9b78ee61b6cbd520d55c",  # bucket Job
    )
)
SERVICE = "seaweedfs.perf-platform.svc.cluster.local"
BUCKET_JOB = "perfeng-checkout-439-bucket-"

BUCKET_ABSENCE = r"""
n=0
until request bootstrap s3api head-bucket --bucket "$bucket" >/tmp/bucket 2>/tmp/error; do
    if grep -Eq '\(404\)|Not Found' /tmp/error; then exit 0; fi
    n=$((n + 1))
    if [ "$n" -gt 15 ]; then cat /tmp/error >&2; exit 1; fi
    sleep 1
done
printf 'Expected an empty store before running the native bucket script\n' >&2
exit 1
"""

ROTATION_KEY = "policies/disposable/rotation-control.json"

ROTATED_CONTROLS = r"""
n=0
until request reader-v2 s3api get-object --bucket "$bucket" --key "$KEY" /tmp/original >/dev/null 2>/tmp/current-error; do
    n=$((n + 1))
    if [ "$n" -gt 15 ]; then cat /tmp/current-error >&2; exit 1; fi
    sleep 1
done
printf '%s  %s\n' "$POLICY_SHA256" /tmp/original | sha256sum -c -
must_fail InvalidAccessKeyId request reader s3api get-object --bucket "$bucket" \
    --key "$KEY" /tmp/retired
printf 'Retired reader rejected and current reader recovered exact bytes\n'
"""

REPLACEMENT_SCOPES = r"""
rotation_key=policies/disposable/rotation-control.json
read_missing "$rotation_key"
must_fail InvalidAccessKeyId request writer s3api put-object --if-none-match '*' \
    --bucket "$bucket" --key "$rotation_key" --body /tmp/foreign
read_missing "$rotation_key"
request writer-v2 s3api put-object --if-none-match '*' --bucket "$bucket" \
    --key "$rotation_key" --body /tmp/foreign >/dev/null
request observer s3api get-object --bucket "$bucket" --key "$rotation_key" /tmp/written >/dev/null
test "$(base64 /tmp/written)" = "$(base64 /tmp/foreign)"
must_fail AccessDenied request reader-v2 s3api put-object --bucket "$bucket" \
    --key "$KEY" --body /tmp/foreign
request observer s3api get-object --bucket "$bucket" --key "$KEY" /tmp/checked >/dev/null
test "$(base64 /tmp/checked)" = "$(base64 /lab/policy.json)"
reporting_role=reader-v2
"""

BOOTSTRAPPED_CONTROLS = r"""
read_missing "$KEY"
must_fail AccessDenied request reader s3api put-object --bucket "$bucket" \
    --key "$KEY" --body /tmp/foreign
read_missing "$KEY"
must_fail AccessDenied request writer s3api put-object --bucket "$bucket" \
    --key "$KEY-foreign" --body /tmp/foreign
read_missing "$KEY-foreign"
"""


def selected_members(retained, descriptor):
    report = verify(retained, descriptor)
    payload = json.loads((retained / "payload.json").read_bytes())
    selected = {}
    for member in payload["members"]:
        checksum = member["digest"].removeprefix("sha256:")
        if checksum not in PINNED_MEMBERS:
            continue
        raw = (retained / member["path"]).read_bytes()
        assert checksum == sha256(raw).hexdigest()
        obj = json.loads(raw)
        metadata = obj["metadata"]
        selected[obj["kind"], metadata.get("name") or metadata["generateName"]] = obj
    assert len(selected) == len(PINNED_MEMBERS)
    assert any(
        item["namespace"] == "perf-platform"
        and item["name"] == "perfeng-s3-server-auth-v3"
        and item["keys"] == ["s3.json"]
        for item in report["requirements"]
    )
    return selected


def storage_auth(path, *, replacement=False):
    synthetic_auth(path)
    config = json.loads(path.read_bytes())
    config["identities"].append(
        {
            "name": "bootstrap",
            "credentials": [
                {
                    "accessKey": "fixture-bootstrap",
                    "secretKey": "disposable-bootstrap-secret",
                }
            ],
            "policyNames": ["bootstrap"],
        }
    )
    config["policies"].append(
        {
            "name": "bootstrap",
            "content": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["s3:CreateBucket", "s3:ListBucket"],
                            "Resource": "arn:aws:s3:::perfeng-artifacts",
                        }
                    ],
                }
            ),
        }
    )
    writer = next(policy for policy in config["policies"] if policy["name"] == "writer")
    scope = json.loads(writer["content"])
    scope["Statement"].append(
        {
            "Effect": "Allow",
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::perfeng-artifacts/{ROTATION_KEY}",
        }
    )
    writer["content"] = json.dumps(scope)
    if replacement:
        for identity in config["identities"]:
            if identity["name"] in ("writer", "reader"):
                role = identity["name"]
                identity["credentials"] = [
                    {
                        "accessKey": f"fixture-{role}-v2",
                        "secretKey": f"disposable-{role}-v2-secret",
                    }
                ]
    path.write_text(json.dumps(config))
    path.chmod(0o600)


def tmp_mount(container):
    return next(
        mount["mountPath"]
        for mount in container["volumeMounts"]
        if mount["name"] == "tmp"
    )


@contextmanager
def storage_backend(members, assets, data, *, version):
    socket_dir = assets.parent / "socket"
    (socket_dir / "s3.sock").unlink(missing_ok=True)
    pod = members["StatefulSet", "seaweedfs"]["spec"]["template"]["spec"]
    server, proxy = pod["containers"]
    assert server["name"] == "seaweedfs" and proxy["name"] == "s3-proxy"
    assert "-s3.iam=false" in server["args"][0]
    (assets / "haproxy.cfg").write_text(
        members["ConfigMap", "seaweedfs-proxy"]["data"]["haproxy.cfg"]
    )
    backend = (
        docker(
            "run",
            "--pull=never",
            "-d",
            "--network",
            "none",
            "--add-host",
            f"{SERVICE}:127.0.0.1",
            "--read-only",
            "--tmpfs",
            tmp_mount(server),
            "--workdir",
            server["workingDir"],
            "--mount",
            f"type=bind,src={assets}/s3-{version}.json,dst=/run/s3-auth/s3.json,readonly",
            "--mount",
            f"type=bind,src={data},dst=/data",
            "--mount",
            f"type=bind,src={socket_dir},dst=/socket",
            "--entrypoint",
            server["command"][0],
            server["image"],
            *server["command"][1:],
            server["args"][0].rstrip() + " -s3.localSocket=/socket/s3.sock",
        )
        .stdout.decode()
        .strip()
    )
    try:
        with pinned_proxy(backend, proxy, assets):
            wait_for_listen_probe(backend, server)
            yield backend
        docker("stop", "--time", "10", backend)
    finally:
        docker("rm", "-f", "-v", backend)


@contextmanager
def pinned_proxy(backend, proxy, assets):
    instance = (
        docker(
            "run",
            "--pull=never",
            "-d",
            "--network",
            f"container:{backend}",
            "--read-only",
            "--mount",
            f"type=bind,src={assets}/haproxy.cfg,dst=/etc/haproxy/haproxy.cfg,readonly",
            "--entrypoint",
            proxy["command"][0],
            proxy["image"],
            *proxy["command"][1:],
        )
        .stdout.decode()
        .strip()
    )
    try:
        yield
    finally:
        docker("rm", "-f", "-v", instance)


def wait_for_listen_probe(backend, server):
    probe = server["readinessProbe"]["exec"]["command"]
    for _ in range(25):
        result = subprocess.run(
            ["docker", "exec", backend, *probe],
            capture_output=True,
            timeout=4,
            check=False,
        )
        if result.returncode == 0:
            return
        sleep(1)
    pytest.fail(
        f"pinned local TCP probe did not become ready: {result.stderr.decode()}"
    )


def run_pinned_bucket_job(members, backend, assets):
    pod = members["Job", BUCKET_JOB]["spec"]["template"]["spec"]
    job = pod["containers"][0]
    config = next(
        volume["configMap"]
        for volume in pod["volumes"]
        if volume["name"] == "release-scripts"
    )
    script = members["ConfigMap", config["name"]]["data"][config["items"][0]["key"]]
    (assets / "bucket.sh").write_text(script)
    env = [
        "-e" + item["name"] + "=" + item["value"]
        for item in job["env"]
        if "value" in item
    ]
    refs = {
        item["name"]: item["valueFrom"]["secretKeyRef"]
        for item in job["env"]
        if "valueFrom" in item
    }
    assert refs == {
        "AWS_ACCESS_KEY_ID": {"name": "perfeng-s3-auth", "key": "access-key"},
        "AWS_SECRET_ACCESS_KEY": {"name": "perfeng-s3-auth", "key": "secret-key"},
    }
    credentials = [
        "-eAWS_ACCESS_KEY_ID=fixture-bootstrap",
        "-eAWS_SECRET_ACCESS_KEY=disposable-bootstrap-secret",
    ]
    return checked_bucket_job(
        "run",
        "--pull=never",
        "--rm",
        "--network",
        f"container:{backend}",
        "--read-only",
        "--tmpfs",
        tmp_mount(job),
        "--user",
        "1000:1000",
        "--cap-drop",
        "ALL",
        "--mount",
        f"type=bind,src={assets}/bucket.sh,dst=/opt/perfeng-release/bucket.sh,readonly",
        *env,
        *credentials,
        "--entrypoint",
        job["command"][0],
        job["image"],
        *job["command"][1:],
    ).stdout


def checked_bucket_job(*args):
    try:
        return docker(*args)
    except subprocess.CalledProcessError as exc:
        pytest.fail(exc.stderr.decode(), pytrace=False)


def verify_rotation(members, assets, data, image, started):
    with storage_backend(members, assets, data, version="v2") as backend:
        output = reporting_cli(backend, assets, image, ROTATED_CONTROLS)
        elapsed = monotonic() - started
        assert (
            b"Retired reader rejected and current reader recovered exact bytes"
            in output
        )
        output = reporting_cli(
            backend, assets, image, REPLACEMENT_SCOPES + REPORT_POLICY
        )
        assert b"Restricted reporting read and exact policy bytes verified" in output
    return elapsed


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("PERFENG_STORAGE_BOOTSTRAP_RELEASE"),
    reason="requires the retained checkout and local disposable Docker",
)
@pytest.mark.parametrize("retained_checkout", [pinned_policy_release], indirect=True)
def test_pinned_storage_consumers_use_a_scoped_disposable_credential_package(
    tmp_path,
    capsys,
    retained_checkout,
    policy_observer,
    record_property,
):
    retained = Path(os.environ["PERFENG_STORAGE_BOOTSTRAP_RELEASE"])
    assets = tmp_path / "assets"
    assets.mkdir()
    socket_dir = tmp_path / "socket"
    socket_dir.mkdir(mode=0o700)
    image = reporting_package(
        assets, Path(os.environ["PERFENG_POLICY_REPORTING_BUNDLE"])
    )
    descriptor = os.environ["PERFENG_STORAGE_BOOTSTRAP_DIGEST"]
    members = selected_members(retained, descriptor)
    data = tmp_path / "data"
    data.mkdir()
    storage_auth(assets / "s3-v1.json")
    storage_auth(assets / "s3-v2.json", replacement=True)
    with storage_backend(members, assets, data, version="v1") as backend:
        reporting_cli(backend, assets, image, BUCKET_ABSENCE)
        bootstrap = run_pinned_bucket_job(members, backend, assets)
        assert b"Artifact bucket exists and is accessible" in bootstrap
        reporting_cli(backend, assets, image, BOOTSTRAPPED_CONTROLS)
        publish_and_resume(
            tmp_path, backend, capsys, retained_checkout, policy_observer
        )
        output = reporting_cli(
            backend, assets, image, AFTER_PUBLICATION + REPORT_POLICY
        )
        assert b"Restricted reporting read and exact policy bytes verified" in output
        restart_started = monotonic()
    elapsed = verify_rotation(members, assets, data, image, restart_started)
    record_property("retained_descriptor", descriptor)
    record_property("synthetic_publisher_descriptor", retained_checkout[1])
    record_property("local_restart_and_revocation_seconds", round(elapsed, 2))
    assert elapsed < 900
