"""Exercise first publication through the installer with a disposable S3 endpoint."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from checkout_fixtures import digest, release
from handoff.cli import main as installed_main
from handoff.models import Record
from policy_publication_lab import main
from policy_publication_wire import PATH, POLICY, Store, s3_server
import test_stage_verifier
from test_stage_verifier import Destination, kubeconfig, recording_processes

retained_checkout = test_stage_verifier.checkout


def policy_release(content=POLICY):
    value = release()
    value.selection["stages"].insert(1, "preparation")
    value.selection["stages"].append("run")
    runtime = value.selection["runtimeTemplates"]
    registry = json.dumps(
        {
            "entries": [
                {"testId": "checkout-api", "policy": "policies/selected.json"},
            ]
        }
    )
    image = "example.invalid/image@sha256:" + "a" * 64
    report = json.dumps(
        {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {},
            "spec": {
                "template": {
                    "spec": {
                        "containers": [{"name": "report", "image": image}],
                        "initContainers": [
                            {
                                "name": "stage-inputs",
                                "image": image,
                                "env": [
                                    {
                                        "name": "PERFENG_S3_ENDPOINT",
                                        "value": "http://seaweedfs.perf-platform.svc.cluster.local:8333",
                                    },
                                ],
                            }
                        ],
                    }
                }
            },
        }
    )
    mapped = {
        "registry.json": ("registry", registry),
        "policies/selected.json": ("nonliteral-policy-key", content.decode()),
        "jobs/reporting.yaml": ("report", report),
    }
    registry_doc = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "registry", "namespace": "work"},
        "data": {key: text for key, text in mapped.values()},
    }
    volumes = [
        {
            "name": runtime["volume"],
            "configMap": {
                "name": "registry",
                "items": [
                    {"path": path, "key": key} for path, (key, _) in mapped.items()
                ],
            },
        }
    ]
    pod = {
        "volumes": volumes,
        "containers": [
            {
                "name": "control-plane",
                "image": image,
                "env": [
                    {"name": runtime["namespaceEnv"], "value": "execution"},
                ],
            }
        ],
    }
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": runtime["deployment"], "namespace": "work"},
        "spec": {"template": {"spec": pod}},
    }
    for obj in (registry_doc, deployment):
        value.graph.append(Record("service", value.revision, "workloads", "work", obj))
    return value


def pytest_generate_tests(metafunc):
    if "retained_checkout" in metafunc.fixturenames:
        metafunc.parametrize("retained_checkout", [policy_release], indirect=True)


@pytest.mark.integration
def test_installed_policy_publication_holds_write(
    tmp_path, capsys, policy_lab, policy_observer
):
    store, command = policy_lab
    writer = str(tmp_path / "writer")
    assert installed_main([*command, "--submit", writer]) == 1
    assert "policy publication held pending Storage review" in capsys.readouterr().err
    assert store.calls == policy_observer.calls == []
    assert not (tmp_path / "attempt").exists()
    assert not (tmp_path / "policy-attempt-reservation").exists()


@pytest.mark.integration
def test_installed_policy_publication_holds_checkpoint(
    tmp_path, capsys, policy_lab, policy_observer
):
    store, command = policy_lab
    writer = tmp_path / "writer"
    assert main([*command, "--submit", str(writer)]) == 1
    assert "policy PUT acknowledgement unavailable" in capsys.readouterr().err
    assert store.object == POLICY and [row[0] for row in store.calls] == ["GET", "PUT"]
    writer.unlink()
    policy_observer.calls.clear()
    store.calls.clear()

    assert installed_main([*command, "--resume"]) == 1
    held = capsys.readouterr()
    assert "policy publication held pending Storage review" in held.err
    assert held.out == ""
    assert store.calls == policy_observer.calls == []
    assert not (tmp_path / "attempt/checkpoint.json").exists()


@pytest.mark.integration
def test_lost_policy_put_is_recovered_by_the_independent_reader(
    tmp_path, capsys, policy_lab
):
    store, command = policy_lab
    writer = str(tmp_path / "writer")
    attempt = tmp_path / "attempt"
    assert main([*command, "--submit", writer]) == 1
    assert "policy PUT acknowledgement unavailable" in capsys.readouterr().err
    assert [row[0] for row in store.calls] == ["GET", "PUT"]
    assert store.object == POLICY and store.writes == 1
    request = (attempt / "request.json").read_bytes()
    assert (attempt / "expected.json").read_bytes() == POLICY
    assert not (attempt / "checkpoint.json").exists()
    assert not (attempt / "put-response.json").exists()

    (tmp_path / "writer").unlink()
    cold = tmp_path / "fresh"
    cold.mkdir()
    report = restart(command, cold, tmp_path)
    assert report["requestDigest"] == digest(request)
    assert report["contentDigest"] == digest(POLICY)
    assert report["range"] == f"bytes 0-{len(POLICY) - 1}/{len(POLICY)}"
    assert (attempt / "policy.json").read_bytes() == POLICY
    assert json.loads((attempt / "checkpoint.json").read_bytes()) == report
    assert [row[0] for row in store.calls] == ["GET", "PUT", "GET"]
    assert store.writes == 1


def cluster_adapter(monkeypatch):
    observer = Destination()
    observer.cluster_uid = "perfeng-disposable-policy"
    original_run = subprocess.run
    recording_processes(monkeypatch, observer)
    cluster_run = subprocess.run

    def route(argv, **kwargs):
        if Path(argv[0]).name == "curl" and "--unix-socket" not in argv:
            return original_run(argv, **kwargs)
        return cluster_run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", route)
    return observer


def cold_call(command, cwd, tmp_path, *mode, live_uid="perfeng-disposable-policy"):
    script = """
import sys
from importlib import resources
from pathlib import Path

from pytest import MonkeyPatch
from policy_publication_lab import main
from test_policy_publication import cluster_adapter

old = resources.files
with MonkeyPatch.context() as monkeypatch:
    cluster_adapter(monkeypatch).cluster_uid = sys.argv[2]
    monkeypatch.setattr(
        resources, "files",
        lambda module: Path(sys.argv[1]) if module == "handoff.registry" else old(module),
    )
    raise SystemExit(main(sys.argv[3:]))
"""
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            script,
            str(tmp_path / "packages"),
            live_uid,
            *command,
            *mode,
        ],
        cwd=cwd,
        env={
            **os.environ,
            "PYTHONPATH": f"{root / 'src'}:{root / 'tests'}:{root / 'tools'}",
        },
        capture_output=True,
        timeout=12,
        check=False,
    )
    assert b"disposable-reader-secret" not in result.stdout + result.stderr
    return result


def restart(command, cwd, tmp_path):
    result = cold_call(command, cwd, tmp_path, "--resume")
    assert result.returncode == 0, result.stderr.decode()
    return json.loads(result.stdout)


@pytest.fixture
def policy_observer(monkeypatch):
    return cluster_adapter(monkeypatch)


def lab_inputs(tmp_path, retained_checkout, policy_observer, endpoint, cert):
    registration = Path(
        kubeconfig(
            tmp_path,
            {
                "server": "https://unused.invalid",
                "certificate-authority-data": "test-ca",
            },
        )
    )
    scope = json.loads(registration.read_text())
    scope["kubeSystemUid"] = policy_observer.cluster_uid
    registration.write_text(json.dumps(scope))
    for role in ("reader", "writer"):
        credential = tmp_path / role
        credential.write_text(
            f"[default]\naws_access_key_id=fixture-{role}\n"
            f"aws_secret_access_key=disposable-{role}-secret\n"
        )
        credential.chmod(0o600)
    approval = tmp_path / "policy-storage-approval.json"
    approval.write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "qualification": "disposable",
                "registration": str(registration),
                "descriptor": retained_checkout[1],
                "targetUid": scope["kubeSystemUid"],
                "endpoint": endpoint,
                "caDigest": digest(cert.read_bytes()),
                "path": PATH,
                "writer": "fixture-writer",
                "reader": "fixture-reader",
            }
        )
    )
    approval.chmod(0o600)
    return [
        "policy-publication",
        *retained_checkout,
        "--registration",
        str(registration),
        "--evidence",
        str(tmp_path),
        "--endpoint",
        endpoint,
        "--ca",
        str(cert),
        "--reader",
        str(tmp_path / "reader"),
        "--attempt",
        str(tmp_path / "attempt"),
    ]


@pytest.fixture
def policy_lab(tmp_path, retained_checkout, policy_observer):
    store = Store()
    with s3_server(tmp_path, store) as (endpoint, cert):
        yield (
            store,
            lab_inputs(tmp_path, retained_checkout, policy_observer, endpoint, cert),
        )


@pytest.mark.integration
def test_existing_policy_reuses_exact_bytes_without_writer(
    tmp_path, capsys, policy_lab
):
    store, command = policy_lab
    store.object = POLICY
    (tmp_path / "writer").unlink()
    assert main([*command, "--observe"]) == 0
    assert json.loads(capsys.readouterr().out)["contentDigest"] == digest(POLICY)
    assert store.writes == 0
    assert store.calls == [("GET", "fixture-reader", PATH)]


@pytest.mark.parametrize(
    "response",
    [
        (404, b"Not Found", {}),
        (404, b"<Error><Code>NoSuchBucket</Code></Error>", {}),
        (403, b"<Error><Code>AccessDenied</Code></Error>", {}),
        (
            206,
            POLICY,
            {"Content-Range": f"bytes 0-{len(POLICY) - 1}/{len(POLICY) + 1}"},
        ),
    ],
)
@pytest.mark.integration
def test_unconfirmed_policy_state_suppresses_writes(
    tmp_path, capsys, policy_lab, response
):
    store, command = policy_lab
    store.read_error = response
    assert main([*command, "--submit", str(tmp_path / "writer")]) == 1
    assert "policy" in capsys.readouterr().err
    assert store.writes == 0
    assert store.calls == [("GET", "fixture-reader", PATH)]
    assert not (tmp_path / "attempt" / "checkpoint.json").exists()


@pytest.mark.integration
def test_denied_reader_write_and_scoped_publisher_use_independent_readback(
    tmp_path,
    capsys,
    policy_lab,
):
    store, command = policy_lab
    store.lose_reply = False
    assert control_put(command, "reader", PATH) == b"403"
    assert main([*command, "--observe"]) == 1
    assert "policy state is unconfirmed" in capsys.readouterr().err
    assert store.object is None and store.writes == 0
    assert control_put(command, "writer", PATH + "-foreign") == b"403"
    assert main([*command, "--submit", str(tmp_path / "writer")]) == 0
    assert json.loads(capsys.readouterr().out)["contentDigest"] == digest(POLICY)
    receipt = json.loads((tmp_path / "attempt/put-response.json").read_bytes())
    assert receipt == {
        "status": 200,
        "bodyDigest": digest(b""),
        "headers": {
            "etag": '"13147ed1aaab79be12137fb1f429b20f"',
            "x-amz-request-id": "fixture-S3-request-17",
            "x-amz-version-id": "ver-fixture_2",
        },
    }
    assert control_put(command, "writer", PATH, conditional=True) == b"412"
    assert main([*command, "--resume"]) == 0
    assert store.writes == 1 and store.object == POLICY
    assert store.calls == [
        ("PUT", "fixture-reader", PATH),
        ("GET", "fixture-reader", PATH),
        ("PUT", "fixture-writer", PATH + "-foreign"),
        ("GET", "fixture-reader", PATH),
        ("PUT", "fixture-writer", PATH),
        ("GET", "fixture-reader", PATH),
        ("PUT", "fixture-writer", PATH),
        ("GET", "fixture-reader", PATH),
    ]


def control_put(command, role, path, *, conditional=False):
    endpoint = command[command.index("--endpoint") + 1]
    ca = command[command.index("--ca") + 1]
    headers = ["--header", "If-None-Match: *"] if conditional else []
    result = subprocess.run(
        [
            "curl",
            "--silent",
            "--config",
            "-",
            "--request",
            "PUT",
            "--cacert",
            ca,
            "--aws-sigv4",
            "aws:amz:us-east-1:s3",
            "--data-binary",
            "different",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            *headers,
            endpoint + path,
        ],
        input=f'user = "fixture-{role}:disposable-{role}-secret"\n'.encode(),
        capture_output=True,
        check=True,
        timeout=5,
    )
    return result.stdout


@pytest.mark.parametrize("same_bytes", [True, False])
@pytest.mark.integration
def test_concurrent_creator_suppresses_replay(tmp_path, capsys, policy_lab, same_bytes):
    store, command = policy_lab
    store.race = (
        POLICY if same_bytes else POLICY.replace(b"checkout-api", b"checkout-new")
    )
    assert main([*command, "--submit", str(tmp_path / "writer")]) == 1
    assert "PUT unresolved" in capsys.readouterr().err
    assert not (tmp_path / "attempt" / "checkpoint.json").exists()
    assert main([*command, "--resume"]) == (0 if same_bytes else 1)
    assert store.object == store.race
    assert store.writes == 0
    assert [row[0] for row in store.calls] == ["GET", "PUT", "GET"]


@pytest.mark.integration
def test_resume_rejects_tampered_scope_and_never_resubmits_absence(
    tmp_path, capsys, policy_lab
):
    store, command = policy_lab
    assert main([*command, "--submit", str(tmp_path / "writer")]) == 1
    capsys.readouterr()
    request = tmp_path / "attempt" / "request.json"
    original = request.read_bytes()
    request.write_bytes(original + b"\n")
    assert main([*command, "--resume"]) == 1
    assert "retained policy evidence differs" in capsys.readouterr().err
    assert [row[0] for row in store.calls] == ["GET", "PUT"]
    request.write_bytes(original)
    store.object = None
    assert main([*command, "--resume"]) == 1
    assert "policy remains absent" in capsys.readouterr().err
    assert [row[0] for row in store.calls] == ["GET", "PUT", "GET"]
    assert store.writes == 1
    assert not (request.parent / "checkpoint.json").exists()


@pytest.mark.parametrize(
    "case",
    [
        ("--endpoint", "https://192.0.2.1:49161", "HTTPS loopback endpoint"),
        ("--endpoint", "https://127.0.0.1:99999", "endpoint port"),
        ("--ca", "empty-ca", "Storage CA"),
        ("--reader", "public-reader", "mode 0600"),
        ("--reader", "wrong-profile", "one private AWS credentials profile"),
        ("--reader", "extra-profile", "one private AWS credentials profile"),
    ],
)
@pytest.mark.integration
def test_bad_policy_route_or_credentials_do_not_send(
    tmp_path, capsys, policy_lab, case
):
    flag, replacement, diagnostic = case
    store, command = policy_lab
    if flag != "--endpoint":
        content = {
            "empty-ca": "",
            "public-reader": "",
            "wrong-profile": "not an AWS profile",
            "extra-profile": "[default]\naws_access_key_id=test\naws_secret_access_key=test\nextra=value\n",
        }[replacement]
        file = tmp_path / replacement
        file.write_text(content)
        file.chmod(0o644 if replacement == "public-reader" else 0o600)
        replacement = str(file)
    command[command.index(flag) + 1] = replacement
    assert main([*command, "--submit", str(tmp_path / "writer")]) == 1
    assert diagnostic in capsys.readouterr().err
    assert store.calls == []


@pytest.mark.integration
def test_repeated_submit_uses_durable_path_and_shared_identity_is_denied(
    tmp_path, capsys, policy_lab
):
    store, command = policy_lab
    assert main([*command, "--submit", str(tmp_path / "reader")]) == 1
    assert "fixture-approved disposable Storage writer" in capsys.readouterr().err
    assert store.calls == []
    assert main([*command, "--submit", str(tmp_path / "writer")]) == 1
    assert main([*command, "--submit", str(tmp_path / "writer")]) == 1
    assert "attempt already exists" in capsys.readouterr().err
    assert [row[0] for row in store.calls] == ["GET", "PUT"]


@pytest.mark.parametrize(
    "field", [None, "targetUid", "endpoint", "path", "writer", "reader"]
)
@pytest.mark.integration
def test_first_put_requires_the_scoped_storage_approval(
    tmp_path, capsys, policy_lab, field
):
    store, command = policy_lab
    approval = tmp_path / "policy-storage-approval.json"
    if field is None:
        approval.unlink()
    else:
        scope = json.loads(approval.read_text())
        scope[field] = "different"
        approval.write_text(json.dumps(scope))
    assert main([*command, "--submit", str(tmp_path / "writer")]) == 1
    assert "disposable Storage approval" in capsys.readouterr().err
    assert store.calls == []
    assert not (tmp_path / "attempt").exists()


@pytest.mark.integration
def test_pending_absence_blocks_fresh_output_in_another_shell(
    tmp_path, capsys, policy_lab
):
    store, command = policy_lab
    store.drop_write = True
    writer = str(tmp_path / "writer")
    assert main([*command, "--submit", writer]) == 1
    assert "acknowledgement unavailable" in capsys.readouterr().err
    assert store.object is None and store.writes == 0

    cold = tmp_path / "cold"
    cold.mkdir()
    resumed = cold_call(command, cold, tmp_path, "--resume")
    assert resumed.returncode == 1
    assert b"policy remains absent" in resumed.stderr
    assert json.loads((tmp_path / "attempt/recovery-absence.json").read_bytes()) == {
        "status": 404,
        "code": "NoSuchKey",
    }
    fresh = command.copy()
    fresh[fresh.index("--attempt") + 1] = str(cold / "fresh-output")
    blocked = cold_call(fresh, cold, tmp_path, "--submit", writer)
    assert blocked.returncode == 1
    assert b"policy attempt already exists" in blocked.stderr
    assert not (cold / "fresh-output").exists()
    assert [row[0] for row in store.calls] == ["GET", "PUT", "GET"]


@pytest.mark.integration
def test_interrupted_preparation_cannot_send_or_resume_a_write(
    tmp_path, capsys, policy_lab
):
    store, command = policy_lab
    command[command.index("--attempt") + 1] = str(tmp_path / "missing-parent/attempt")
    assert main([*command, "--submit", str(tmp_path / "writer")]) == 1
    capsys.readouterr()
    assert main([*command, "--resume"]) == 1
    assert "policy attempt preparation was interrupted" in capsys.readouterr().err
    assert [row[0] for row in store.calls] == ["GET"]


def enroll_disposable_storage(tmp_path, command, policy_observer, case):
    """Provision independently scoped approval alongside the disposable checkout trust."""
    uid = "ccb8c942-f2a8-4988-93a4-e57cf82fc10f"
    context = "kind-perfeng-storage19-disposable"
    if case == "checkout-13":
        context = "kind-perfeng-checkout-13"
    policy_observer.cluster_uid = "foreign" if case == "live-uid" else uid
    registration = Path(command[command.index("--registration") + 1])
    record = json.loads(registration.read_bytes())
    config = Path(record["kubeconfig"])
    config.write_text(config.read_text().replace("stage-target", context))
    registration.write_text(
        json.dumps({**record, "context": context, "kubeSystemUid": uid})
    )
    local = tmp_path / "policy-storage-approval.json"
    enrollment = Path(command[command.index("--checkout-enrollment") + 1])
    approvals = enrollment / "disposable-storage"
    approvals.mkdir()
    scoped = approvals / (uid + ".json")
    scope = {
        **json.loads(local.read_bytes()),
        "schemaVersion": 2,
        "context": context,
        "targetUid": uid,
    }
    if case == "endpoint":
        scope["endpoint"] += "0"
    if case == "uid":
        scope["targetUid"] = "ccb8c942-f2a8-4988-93a4-e57cf82fc10e"
    local.write_text(json.dumps(scope))
    if case != "missing":
        scoped.write_bytes(local.read_bytes())
        scoped.chmod(0o600)
    return uid


@pytest.mark.integration
@pytest.mark.parametrize(
    "case", ["enrolled", "missing", "endpoint", "checkout-13", "uid", "live-uid"]
)
def test_disposable_target_enrollment(
    tmp_path, capsys, policy_lab, policy_observer, case
):
    store, command = policy_lab
    uid = enroll_disposable_storage(tmp_path, command, policy_observer, case)
    assert main([*command, "--submit", str(tmp_path / "writer")]) == 1
    if case == "enrolled":
        assert "acknowledgement unavailable" in capsys.readouterr().err
        assert store.object == POLICY and store.writes == 1
        (tmp_path / "writer").unlink()
        cold = tmp_path / "cold"
        cold.mkdir()
        recovered = cold_call(command, cold, tmp_path, "--resume", live_uid=uid)
        assert recovered.returncode == 0, recovered.stderr.decode()
        assert json.loads(recovered.stdout)["targetUid"] == uid
        assert (tmp_path / "attempt/policy.json").read_bytes() == POLICY
        assert [row[0] for row in store.calls] == ["GET", "PUT", "GET"]
    else:
        assert not store.calls
        assert not (tmp_path / "attempt").exists()
