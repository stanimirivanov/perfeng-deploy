"""Exercise the disposable rehearsal entry points with external tools fenced off."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
CREATE = "qualification/checkout-hold/test_root_create_live.py"
SYNC = "qualification/checkout-hold/test_root_sync_live.py"
CREATE_NAME = "perfeng-preflight-create-disposable"
FOREIGN_NAME = "perfeng-preflight-create-foreign"
SYNC_NAME = "perfeng-preflight-sync-disposable"

TOOL = """import json, os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
args = sys.argv[1:]
with Path(os.environ["REHEARSAL_LOG"]).open("a") as log:
    log.write(json.dumps([name, *args]) + "\\n")
if name == "docker" and args[:2] == ["context", "inspect"]:
    print("unix:///var/run/docker.sock")
elif name == "kind" and len(args) == 4 and args[0] == "get" and args[2] == "--name":
    assert os.environ["KIND_EXPERIMENTAL_PROVIDER"] == "docker"
    assert os.environ["DOCKER_HOST"] == "unix:///var/run/docker.sock"
    if args[1] == "nodes":
        print(args[3] + "-control-plane")
    elif args[1] == "kubeconfig":
        print((Path(os.environ["KIND_CONFIGS"]) / args[3]).read_text())
    else:
        sys.exit(99)
elif name == "kubectl" and args[4:] == [
    "--request-timeout=8s", "get", "namespace", "kube-system", "-o", "json"
]:
    snapshot = Path(args[1])
    assert snapshot.parent != Path(os.environ["REHEARSAL_LAB"])
    assert snapshot.stat().st_mode & 0o777 == 0o600
    verified = json.loads(snapshot.read_text())
    context = args[3]
    assert verified == json.loads(
        (Path(os.environ["KIND_CONFIGS"]) / context.removeprefix("kind-")).read_text()
    )
    if context == os.environ.get("REHEARSAL_FAIL_PROBE"):
        print("should-not-leak-canary", file=sys.stderr)
        sys.exit(99)
    print(json.dumps({
        "kind": "Namespace", "metadata": {"name": "kube-system", "uid": context}
    }))
elif name == "kubectl" and args[4:8] == ["-n", "argocd", "rollout", "status"]:
    pass
elif name == "kubectl" and args[4:] == ["get", "applications", "-A", "-o", "json"]:
    print('{"items": []}')
else:
    sys.exit(99)
"""


def config(name, port):
    context = f"kind-{name}"
    return {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": context,
        "clusters": [
            {
                "name": context,
                "cluster": {
                    "server": f"https://127.0.0.1:{port}",
                    "certificate-authority-data": "Y2E=",
                },
            }
        ],
        "contexts": [
            {
                "name": context,
                "context": {"cluster": context, "user": context},
            }
        ],
        "users": [
            {
                "name": context,
                "user": {
                    "client-certificate-data": "Y2VydA==",
                    "client-key-data": "a2V5",
                },
            }
        ],
    }


def stage_fake_tools(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("kubectl", "argocd", "docker", "git", "kind", "cosign", "openssl"):
        writer = bin_dir / name
        writer.write_text(f"#!{sys.executable}\n" + TOOL)
        writer.chmod(0o700)
    return bin_dir


def stage_retained_inputs(tmp_path):
    retained = tmp_path / "retained"
    (retained / "layout/blobs/sha256").mkdir(parents=True)
    for name in (
        "receipt.json",
        "policy.dsse.json",
        "approval.dsse.json",
        "approval-membership.json",
        "layout/index.json",
        "layout/oci-layout",
    ):
        (retained / name).write_text("{}")
    return retained


@pytest.fixture
def rehearsal(tmp_path):
    bin_dir = stage_fake_tools(tmp_path)
    log = tmp_path / "commands"
    trusted = tmp_path / "kind-configs"
    trusted.mkdir()
    lab = tmp_path / "lab"
    lab.mkdir(mode=0o700)

    def enroll(name, path, port):
        raw = json.dumps(config(name, port))
        (trusted / name).write_text(raw)
        path.write_text(raw)
        path.chmod(0o600)

    enroll(CREATE_NAME, lab / "admin.kubeconfig", 30101)
    enroll(FOREIGN_NAME, lab / "foreign.kubeconfig", 30102)
    retained = stage_retained_inputs(tmp_path)
    root = tmp_path / "trusted-root.json"
    root.write_text("{}")
    (lab / "audit-policy.yaml").write_text("{}")
    env = {
        **{
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("PERFENG_", "DOCKER_", "PYTEST_", "KIND_"))
            and key not in {"PYTHONPATH", "KUBECONFIG"}
        },
        "PATH": str(bin_dir),
        "REHEARSAL_LOG": str(log),
        "REHEARSAL_LAB": str(lab),
        "KIND_CONFIGS": str(trusted),
        "PERFENG_ROOT_CREATE_CLUSTER": CREATE_NAME,
        "PERFENG_ROOT_SYNC_CLUSTER": SYNC_NAME,
        "PERFENG_ROOT_SYNC_RELEASE": str(retained),
        "PERFENG_ROOT_SYNC_TRUSTED_ROOT": str(root),
        "PERFENG_TEST_COSIGN": str(bin_dir / "cosign"),
    }

    def run(test, *, opt_in=True, docker_host=None, fail_probe=None):
        log.write_text("")
        settings = env.copy()
        if opt_in:
            case = "CREATE" if test.split("::")[0] == CREATE else "SYNC"
            settings[f"PERFENG_ROOT_{case}_LAB"] = str(lab)
        if docker_host:
            settings["DOCKER_HOST"] = docker_host
        if fail_probe:
            settings["REHEARSAL_FAIL_PROBE"] = fail_probe
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "--tb=short", test],
            cwd=ROOT,
            env=settings,
            capture_output=True,
            timeout=30,
            text=True,
        )
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        return result, calls

    return lab, retained, trusted, run


@pytest.mark.parametrize("test", [CREATE, SYNC])
def test_direct_selection_without_opt_in_skips_without_tools(rehearsal, test):
    *_, run = rehearsal
    result, calls = run(test, opt_in=False)
    assert result.returncode == 0 and "skipped" in result.stdout, result.stdout
    assert calls == []


@pytest.mark.parametrize(
    "case", ["missing-foreign", "missing-release", "missing-receipt"]
)
def test_missing_input_refuses_in_setup_before_using_any_tool(rehearsal, case):
    lab, retained, _, run = rehearsal
    if case == "missing-foreign":
        (lab / "foreign.kubeconfig").unlink()
        test = CREATE + "::test_disposable"
        diagnostic = "missing or unreadable foreign.kubeconfig"
    elif case == "missing-release":
        retained.rename(retained.with_name("absent"))
        test = SYNC
        diagnostic = "missing or unreadable PERFENG_ROOT_SYNC_RELEASE"
    else:
        (retained / "receipt.json").unlink()
        test = SYNC
        diagnostic = "missing or unreadable retained receipt.json"
    result, calls = run(test)
    assert result.returncode == 1 and diagnostic in result.stdout, result.stdout
    assert "ERROR at setup" in result.stdout, result.stdout
    assert calls == []


@pytest.mark.parametrize(
    "change",
    ["context", "unrelated-loopback", "foreign-ca", "proxy", "insecure", "tls-name"],
)
def test_foreign_target_refuses_before_even_the_primary_can_mutate(rehearsal, change):
    lab, _, _, run = rehearsal
    path = lab / "foreign.kubeconfig"
    document = json.loads(path.read_text())
    cluster = document["clusters"][0]["cluster"]
    if change == "context":
        document["current-context"] = f"kind-{CREATE_NAME}"
    elif change == "unrelated-loopback":
        cluster["server"] = "https://127.0.0.1:30103"
    elif change == "foreign-ca":
        cluster["certificate-authority-data"] = "b3RoZXItY2E="
    elif change == "proxy":
        cluster["proxy-url"] = "https://proxy-canary.invalid"
    elif change == "insecure":
        cluster["insecure-skip-tls-verify"] = True
    else:
        cluster["tls-server-name"] = "tls-canary.invalid"
    path.write_text(json.dumps(document))
    result, calls = run(CREATE + "::test_disposable")
    assert (
        result.returncode == 1 and "foreign.kubeconfig does not match" in result.stdout
    )
    assert "ERROR at setup" in result.stdout
    assert not any(
        canary in result.stdout + result.stderr
        for canary in ("proxy-canary", "tls-canary", "30103", "b3RoZXItY2E=")
    )
    assert [
        call[1:] for call in calls if call[0] == "kind" and call[2] == "kubeconfig"
    ] == [
        ["get", "kubeconfig", "--name", CREATE_NAME],
        ["get", "kubeconfig", "--name", FOREIGN_NAME],
    ]
    assert {call[0] for call in calls} == {"docker", "kind"}


def test_sync_refuses_unrelated_loopback_and_remote_docker(rehearsal):
    lab, _, kind, run = rehearsal
    path = lab / "admin.kubeconfig"
    (kind / SYNC_NAME).write_text(json.dumps(config(SYNC_NAME, 30104)))
    path.write_text(json.dumps(config(SYNC_NAME, 30105)))
    result, calls = run(SYNC)
    assert result.returncode == 1 and "admin.kubeconfig does not match" in result.stdout
    assert {call[0] for call in calls} == {"docker", "kind"}
    result, calls = run(SYNC, docker_host="tcp://remote-engine-canary.invalid:2376")
    assert result.returncode == 1 and "local Docker Unix socket" in result.stdout
    assert "remote-engine-canary" not in result.stdout + result.stderr
    assert calls == []


def test_create_requests_identity_from_both_private_snapshots_before_writes(rehearsal):
    *_, run = rehearsal
    result, calls = run(CREATE + "::test_disposable", fail_probe=f"kind-{FOREIGN_NAME}")
    assert (
        result.returncode == 1
        and "could not verify the kube-system namespace" in result.stdout
    )
    assert "ERROR at setup" in result.stdout
    assert "should-not-leak-canary" not in result.stdout + result.stderr
    requests = [call for call in calls if call[0] == "kubectl"]
    assert [call[4] for call in requests] == [
        f"kind-{CREATE_NAME}",
        f"kind-{FOREIGN_NAME}",
    ]
    for request in requests:
        assert request[5:] == [
            "--request-timeout=8s",
            "get",
            "namespace",
            "kube-system",
            "-o",
            "json",
        ]


def test_missing_cosign_refuses_before_using_external_tools(rehearsal):
    lab, _, _, run = rehearsal
    (lab.parent / "bin" / "cosign").unlink()
    result, calls = run(CREATE)
    assert (
        result.returncode == 1
        and "missing or unreadable PERFENG_TEST_COSIGN" in result.stdout
    )
    assert calls == []


def test_sync_refuses_invalid_retained_checkout_before_any_write(rehearsal):
    lab, _, kind, run = rehearsal
    selected = json.dumps(config(SYNC_NAME, 30104))
    (kind / SYNC_NAME).write_text(selected)
    (lab / "admin.kubeconfig").write_text(selected)
    result, calls = run(SYNC)
    assert (
        result.returncode == 1
        and "retained checkout inputs are invalid" in result.stdout
    )
    assert {call[0] for call in calls} == {"docker", "kind", "kubectl"}
    kube_reads = [call[5:] for call in calls if call[0] == "kubectl"]
    assert len(kube_reads) == 5
    assert all(
        args[0] in {"get", "--request-timeout=8s"} or args[2:4] == ["rollout", "status"]
        for args in kube_reads
    )
