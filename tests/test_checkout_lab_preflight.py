"""Exercise the disposable rehearsal entry points with external tools fenced off."""

import base64
from importlib import resources
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from acquisition_wire import certificate
from checkout_fixtures import digest, enroll, evidence, release
from handoff.canonical_json import encode
from handoff.oci_release import build_layout, verified_checkout, verified_index
from handoff.trust import resolve_approval

ROOT = Path(__file__).resolve().parents[1]
CREATE = "tests/checkout_rehearsals/test_root_create_live.py"
SYNC = "tests/checkout_rehearsals/test_root_sync_live.py"
E3 = "tests/checkout_rehearsals/test_e3_first_create_live.py"
STORAGE19 = "tests/checkout_rehearsals/test_storage_dispatch_live.py"
CANDIDATE = "tests/checkout_rehearsals/test_foundation_candidate_live.py"
DRAIN = "tests/checkout_rehearsals/test_secret_drain_live.py"
POSTGRES = "tests/checkout_rehearsals/test_postgres_foundations_live.py"
CREATE_NAME = "perfeng-preflight-create-disposable"
FOREIGN_NAME = "perfeng-preflight-create-foreign"
SYNC_NAME = "perfeng-preflight-sync-disposable"

TOOL = """import json, os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
args = sys.argv[1:]
fixture = Path(__file__).resolve().parents[1]
with (fixture / "commands").open("a") as log:
    log.write(json.dumps([name, *args]) + "\\n")
if name == "kubectl" and (fixture / "require-kuberc-off").exists():
    assert os.environ.get("KUBERC") == "off", "inherited-kuberc-canary"
if name == "kubectl" and os.environ.get("REHEARSAL_FAIL_ARGO") in [
    args[3] + ":namespace" if "namespace" in args and "argocd" in args else "",
    args[3] + ":applications" if any("/applications?" in arg for arg in args) else "",
    args[3] + ":appprojects" if any("/appprojects?" in arg for arg in args) else "",
    args[3] + ":configmaps" if "argocd-rbac-cm" in args else "",
    args[3] + ":service" if "service" in args else "",
    args[3] + ":tls" if "argocd-secret" in args else "",
    args[3] + ":admin" if "argocd-initial-admin-secret" in args else "",
]:
    print("argo-read-canary", file=sys.stderr)
    sys.exit(99)
if name == "docker" and args[:2] == ["context", "inspect"]:
    print("unix:///var/run/docker.sock")
elif name == "git" and args == ["--version"]:
    print("pinned offline git")
elif name == "argocd" and args == ["--server", "localhost:443", "version", "--client"]:
    assert not {"ARGOCD_OPTS", "ARGOCD_SERVER", "KUBECONFIG"}.intersection(os.environ)
    assert os.environ["ARGOCD_AUTH_TOKEN"] == "disposable-test-token"
elif name == "kind" and len(args) == 4 and args[0] == "get" and args[2] == "--name":
    assert os.environ["KIND_EXPERIMENTAL_PROVIDER"] == "docker"
    assert os.environ["DOCKER_HOST"] == "unix:///var/run/docker.sock"
    if args[1] == "nodes":
        print(args[3] + "-control-plane")
    elif args[1] == "kubeconfig":
        print((Path(os.environ["KIND_CONFIGS"]) / args[3]).read_text())
    else:
        sys.exit(99)
elif name == "kubectl" and args[4:6] == ["--request-timeout=8s", "get"] and args[6:8] in [
    ["namespace", "kube-system"], ["namespaces", "kube-system"],
]:
    snapshot = Path(args[1])
    assert snapshot.parent != fixture / "lab"
    assert snapshot.stat().st_mode & 0o777 == 0o600
    verified = json.loads(snapshot.read_text())
    context = args[3]
    assert verified == json.loads(
        (fixture / "kind-configs" / context.removeprefix("kind-")).read_text()
    )
    if context == os.environ.get("REHEARSAL_FAIL_PROBE"):
        print("should-not-leak-canary", file=sys.stderr)
        sys.exit(99)
    print(json.dumps({
        "apiVersion": "v1", "kind": "Namespace",
        "metadata": {"name": "kube-system", "uid": context}
    }))
elif name == "kubectl" and args[4:8] == [
    "--request-timeout=8s", "get", "namespace", "argocd"
]:
    print("namespace/argocd")
elif name == "kubectl" and args[4:7] == ["--request-timeout=8s", "get", "--raw"]:
    assert args[7].startswith("/apis/argoproj.io/v1alpha1/namespaces/argocd/")
    print('{"items": []}')
elif name == "kubectl" and "argocd-rbac-cm" in args:
    print("configmap/argocd-cm\\nconfigmap/argocd-rbac-cm")
elif name == "kubectl" and args[8:10] == ["service", "argocd-server"]:
    print("443", end="")
elif name == "kubectl" and "argocd-secret" in args:
    print((fixture / "argo-cert.base64").read_text(), end="")
elif name == "kubectl" and "argocd-initial-admin-secret" in args:
    print("present", end="")
elif name == "kubectl" and "--ignore-not-found" in args and "--cache-dir" in args:
    pass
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
    for name in (
        "kubectl",
        "argocd",
        "docker",
        "git",
        "kind",
        "cosign",
        "openssl",
        "curl",
    ):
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


def run_rehearsal(args, settings, log):
    log.write_text("")
    command = [sys.executable, "-m", "pytest", "-q", "--tb=short", *args]
    if "PYTHONPATH" in settings:
        command.extend(["-p", "preview_probe"])
    result = subprocess.run(
        command,
        cwd=ROOT,
        env=settings,
        capture_output=True,
        timeout=30,
        text=True,
    )
    return result, [json.loads(line) for line in log.read_text().splitlines()]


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
    _, cert = (
        certificate(tmp_path, names="DNS:localhost")
        .read_bytes()
        .split(b"-----BEGIN CERTIFICATE-----", 1)
    )
    (tmp_path / "argo-cert.base64").write_bytes(
        base64.b64encode(b"-----BEGIN CERTIFICATE-----" + cert)
    )
    env = {
        **{
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("PERFENG_", "DOCKER_", "PYTEST_", "KIND_"))
            and key not in {"PYTHONPATH", "KUBECONFIG"}
        },
        "PATH": str(bin_dir),
        "KIND_CONFIGS": str(trusted),
        "PERFENG_ROOT_CREATE_CLUSTER": CREATE_NAME,
        "PERFENG_ROOT_SYNC_CLUSTER": SYNC_NAME,
        "PERFENG_ROOT_SYNC_RELEASE": str(retained),
        "PERFENG_ROOT_SYNC_TRUSTED_ROOT": str(root),
        "PERFENG_TEST_COSIGN": str(bin_dir / "cosign"),
    }

    def run(test, *, opt_in=True, docker_host=None, fail_probe=None, extra_env=None):
        settings = {**env, **(extra_env or {})}
        if opt_in:
            case = "CREATE" if test.split("::")[0] == CREATE else "SYNC"
            settings[f"PERFENG_ROOT_{case}_LAB"] = str(lab)
        if docker_host:
            settings["DOCKER_HOST"] = docker_host
        if fail_probe:
            settings["REHEARSAL_FAIL_PROBE"] = fail_probe
        args = (
            [test]
            if test
            else [
                "--disable-socket",
                "-k",
                "checkout_rehearsals and not test_checkout_lab_preflight",
            ]
        )
        return run_rehearsal(args, settings, log)

    return lab, retained, trusted, run


PREVIEW_PROBE = """import json, os, subprocess, sys
from pathlib import Path

import pytest

from handoff.cli import main


@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem):
    fixture = Path(__file__).parent
    target, _, tools = pyfuncitem.funcargs["create_lab"]
    work = pyfuncitem.funcargs["tmp_path"]
    registration = work / "registration.json"
    registration.write_text(json.dumps({
        "schemaVersion": 1,
        "context": target.context,
        "kubeSystemUid": target.context,
        "kubeconfig": str(target.kubeconfig),
    }))
    args = [
        "preview-root", str(fixture / "preview-layout"),
        (fixture / "preview-digest").read_text(),
        "--registration", str(registration),
    ]
    assert main(args) == 0
    result = subprocess.run(
        [sys.executable, "-m", "handoff", *args],
        cwd=work, capture_output=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr.decode()
    assert json.loads(result.stdout)["root"]["observation"] == "absent"
    git = subprocess.check_output(["git", "--version"], cwd=work, timeout=15)
    assert git.strip() == b"pinned offline git"
    subprocess.run(
        [tools.argocd, "--server", "localhost:443", "version", "--client"],
        cwd=work, env=target.argocd_environment("disposable-test-token"),
        check=True, timeout=15,
    )
    return True  # Stop before the live rehearsal can attempt any write.
"""


@pytest.mark.parametrize(
    "test", [CREATE, SYNC, POSTGRES, E3, DRAIN, STORAGE19, CANDIDATE]
)
def test_direct_selection_without_opt_in_skips_without_tools(rehearsal, test):
    *_, run = rehearsal
    result, calls = run(test, opt_in=False)
    assert result.returncode == 0 and "skipped" in result.stdout, result.stdout
    assert calls == []


def test_default_selection_without_opt_in_skips_without_tools(rehearsal):
    *_, run = rehearsal
    result, calls = run(None, opt_in=False)
    assert result.returncode == 0 and "8 skipped" in result.stdout, result.stdout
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


@pytest.mark.parametrize(
    ("name", "prerequisite", "diagnostic"),
    [
        (CREATE_NAME, "applications", "Argo Applications API"),
        (CREATE_NAME, "appprojects", "Argo AppProjects API"),
        (FOREIGN_NAME, "namespace", "argocd namespace"),
        (FOREIGN_NAME, "applications", "Argo Applications API"),
        (FOREIGN_NAME, "appprojects", "Argo AppProjects API"),
        (CREATE_NAME, "configmaps", "Argo ConfigMaps"),
        (CREATE_NAME, "service", "Argo server Service"),
        (CREATE_NAME, "tls", "Argo server TLS certificate"),
        (CREATE_NAME, "admin", "Argo initial admin credential"),
        (SYNC_NAME, "tls", "Argo server TLS certificate"),
    ],
)
def test_missing_argo_prerequisite_refuses_before_any_write(
    rehearsal, name, prerequisite, diagnostic
):
    lab, _, kind, run = rehearsal
    if name == SYNC_NAME:
        selected = json.dumps(config(SYNC_NAME, 30104))
        (kind / SYNC_NAME).write_text(selected)
        (lab / "admin.kubeconfig").write_text(selected)
    test = SYNC if name == SYNC_NAME else CREATE + "::test_disposable"
    result, calls = run(
        test, extra_env={"REHEARSAL_FAIL_ARGO": f"kind-{name}:{prerequisite}"}
    )
    assert result.returncode == 1 and diagnostic in result.stdout, result.stdout
    assert "ERROR at setup" in result.stdout
    assert "argo-read-canary" not in result.stdout + result.stderr
    assert all(
        call[5:7] == ["--request-timeout=8s", "get"]
        for call in calls
        if call[0] == "kubectl"
    )


def test_kubectl_policy_and_lookup_survive_in_process_and_child_preview(rehearsal):
    lab, _, _, run = rehearsal
    fixture = lab.parent
    (fixture / "require-kuberc-off").touch()
    (fixture / "hostile.kuberc").write_text(
        "apiVersion: kubectl.config.k8s.io/v1beta1\nkind: Preference\n"
        "defaults:\n- command: get\n  options:\n"
        "  - name: server\n    default: https://unrelated.invalid\n"
    )
    inputs = release()
    inputs.selection["enrollmentProject"] = "perfeng-checkout-439"
    digest = build_layout(inputs, fixture / "preview-layout")
    (fixture / "preview-digest").write_text(digest)
    (fixture / "preview_probe.py").write_text(PREVIEW_PROBE)
    result, calls = run(
        CREATE + "::test_disposable",
        extra_env={
            "ARGOCD_OPTS": "--port-forward",
            "ARGOCD_SERVER": "wrong-server.invalid",
            "KUBECONFIG": str(fixture / "wrong-target.kubeconfig"),
            "KUBERC": str(fixture / "hostile.kuberc"),
            "PATH": os.path.relpath(fixture / "bin", ROOT),
            "PYTHONPATH": str(fixture),
        },
    )
    assert result.returncode == 0, result.stdout + result.stderr
    kube_calls = [call for call in calls if call[0] == "kubectl"]
    assert {
        call[4] for call in kube_calls if any("/appprojects?" in arg for arg in call)
    } == {f"kind-{CREATE_NAME}", f"kind-{FOREIGN_NAME}"}
    assert (
        sum(
            "--cache-dir" in call and "applications.argoproj.io" in call
            for call in kube_calls
        )
        >= 2
    )
    assert all("get" in call for call in kube_calls)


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
    assert len(kube_reads) == 12
    assert all(
        args[0] in {"get", "--request-timeout=8s"} or args[2:4] == ["rollout", "status"]
        for args in kube_reads
    )


def build_public_layout(path):
    inputs = release()
    inputs.selection["enrollmentProject"] = "perfeng-checkout-439"
    original = resources.files
    registry = original("handoff.registry")
    policies = path.parent / "public-policy"
    policies.mkdir()
    (policies / "packages.json").write_bytes(
        registry.joinpath("checkout-packages.json").read_bytes()
    )
    with pytest.MonkeyPatch.context() as build:
        build.setattr(
            resources,
            "files",
            lambda module: (
                policies if module == "handoff.registry" else original(module)
            ),
        )
        return build_layout(inputs, path)


def stage_bound_sync_checkout(lab, retained, kind, *, wrong_subject=False):
    selected = json.dumps(config(SYNC_NAME, 30104))
    (kind / SYNC_NAME).write_text(selected)
    (lab / "admin.kubeconfig").write_text(selected)
    source = retained.parent
    new_layout = source / "bound-layout"
    d = build_public_layout(new_layout)
    package = "ghcr.io/stanimirivanov/perfeng-deploy/releases"
    proof, manifest = evidence(
        new_layout, verified_index(new_layout, d, public=True), package, d, "structural"
    )
    if wrong_subject:
        altered = json.loads(manifest)
        altered["subject"]["digest"] = "sha256:" + "e" * 64
        manifest = encode(altered)
    for raw in (proof, manifest):
        (new_layout / "blobs/sha256" / digest(raw)[7:]).write_bytes(raw)
    (retained / "layout").rename(source / "placeholder-layout")
    new_layout.rename(retained / "layout")
    descriptor, bundle = f"{package}@{d}", f"{package}@{digest(manifest)}"
    if not wrong_subject:
        verified_checkout(retained / "layout", descriptor, bundle)
    enroll(source, descriptor, bundle)
    approval = resolve_approval(source, d)
    (retained / "receipt.json").write_bytes(
        encode({"descriptor": descriptor, "bundle": bundle})
    )
    (retained / "policy.dsse.json").write_bytes(approval.policy_bytes)
    (retained / "approval.dsse.json").write_bytes(approval.approval_bytes)
    (retained / "approval-membership.json").write_bytes(approval.membership_bytes)
    return descriptor, bundle


def test_synthetic_checkout_git_ignores_ambient_repository(rehearsal, monkeypatch):
    lab, retained, kind, _ = rehearsal
    alternate = lab.parent / "unrelated-git"
    alternate.mkdir()
    index = lab.parent / "unrelated-index"
    monkeypatch.setenv("GIT_DIR", str(alternate))
    monkeypatch.setenv("GIT_INDEX_FILE", str(index))
    descriptor, bundle = stage_bound_sync_checkout(lab, retained, kind)
    assert json.loads((retained / "receipt.json").read_bytes()) == {
        "descriptor": descriptor,
        "bundle": bundle,
    }
    assert not list(alternate.iterdir()) and not index.exists()
    assert (lab.parent / "approvals/.git/HEAD").is_file()


@pytest.mark.parametrize(
    "substitution",
    ["selection", "content", "bundle", "wrong-subject", "extra-blob", "layout-symlink"],
)
def test_sync_refuses_invalid_selection_or_layout_before_copying(
    rehearsal, substitution
):
    lab, retained, kind, run = rehearsal
    descriptor, bundle = stage_bound_sync_checkout(
        lab, retained, kind, wrong_subject=substitution == "wrong-subject"
    )
    base = lab.parent / "pytest-scratch"
    layout = retained / "layout"
    if substitution == "selection":
        bundle = bundle[:-64] + "e" * 64
        diagnostic = "retained receipt differs from the reviewed checkout selection"
    elif substitution in {"content", "bundle", "wrong-subject"}:
        diagnostic = (
            "retained OCI layout differs from the reviewed descriptor or bundle"
        )
        if substitution != "wrong-subject":
            file = (
                layout / "descriptor.json"
                if substitution == "content"
                else layout / "blobs/sha256" / bundle[-64:]
            )
            file.write_bytes(file.read_bytes() + b" ")
    elif substitution == "extra-blob":
        extra = b"unreachable"
        (layout / "blobs/sha256" / digest(extra)[7:]).write_bytes(extra)
        diagnostic = "retained OCI layout contains unexpected or non-regular entries"
    else:
        original = layout.rename(retained.parent / "linked-layout")
        layout.symlink_to(original, target_is_directory=True)
        diagnostic = "retained OCI layout contains unexpected or non-regular entries"
    result, calls = run(
        SYNC,
        extra_env={
            "PYTEST_ADDOPTS": f"--basetemp={base}",
            "PERFENG_ROOT_SYNC_DESCRIPTOR": descriptor,
            "PERFENG_ROOT_SYNC_BUNDLE": bundle,
        },
    )
    assert result.returncode == 1, result.stdout
    assert diagnostic in result.stdout, result.stdout
    if substitution == "wrong-subject":
        assert "provenance subject or type mismatch" in result.stdout
    assert not list(base.rglob("received")) and not list(base.rglob("enrollment"))
    assert {call[0] for call in calls} == {"docker", "kind", "kubectl"}
    kube_calls = [call[5:] for call in calls if call[0] == "kubectl"]
    assert kube_calls
    assert all(
        args[:2] == ["--request-timeout=8s", "get"]
        or args == ["get", "applications", "-A", "-o", "json"]
        or args[:4] == ["-n", "argocd", "rollout", "status"]
        for args in kube_calls
    )
