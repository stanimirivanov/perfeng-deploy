"""Exercise the first book section through the installed launcher outside the tree."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
from zipfile import ZipFile

import pytest
import yaml

from checkout_fixtures import checkout_registry
from handoff.trust import resolve_approval
from installer.book import audit

ROOT = Path(__file__).resolve().parents[1]
# This runs inside the clean venv. Only the test transport and synthetic package
# selection are substituted. The launcher, approval checks and Cosign are real.
TRANSPORT = """
import os
import socket
from importlib import resources
from pathlib import Path
from acquisition_wire import fixture_transport

root = Path(os.environ["CHECKOUT_SESSION"]) / "enrollment"
original = resources.files
resources.files = lambda name: root / "policies" if name == "handoff.registry" else original(name)
fixture_transport_context = fixture_transport(int(os.environ["FIXTURE_PORT"]), os.environ["FIXTURE_CA"])
fixture_transport_context.__enter__()
if probe_port := os.environ.get("PROBE_PORT"):
    bind = socket.socket.bind
    def fixture_bind(sock, address):
        assert address == ("127.0.0.1", 18459)
        return bind(sock, (address[0], int(probe_port)))
    socket.socket.bind = fixture_bind
"""


@pytest.fixture(scope="module")
def distribution(tmp_path_factory):
    """Use CI's exact output or exercise the same build locally."""
    if "INSTALLER_DIST" in os.environ:
        return Path(os.environ["INSTALLER_DIST"])
    dist = tmp_path_factory.mktemp("installer")
    workflow = yaml.safe_load((ROOT / ".github/workflows/handoff.yml").read_text())
    (build,) = [
        step["run"]
        for step in workflow["jobs"]["installer"]["steps"]
        if step.get("id") == "installer"
    ]
    subprocess.run(
        ["bash", "-ec", build],
        cwd=ROOT,
        env={**os.environ, "INSTALLER_DIST": str(dist)},
        check=True,
        timeout=120,
    )
    return dist


@pytest.fixture
def installed(tmp_path, distribution):
    """Install only the artifact and pinned runtime set using its own book."""
    dist = distribution
    assert os.environ.get("PERFENG_TEST_COSIGN"), (
        "stage the pinned Cosign for the installed test"
    )
    assert (dist / "installer-runbook.md").read_bytes() == (
        ROOT / "docs/installer-runbook.md"
    ).read_bytes()
    (wheel,) = dist.glob("*.whl")
    with ZipFile(wheel) as archive:
        assert {
            name
            for name in archive.namelist()
            if name.startswith("handoff/") and name.endswith(".py")
        } == {
            path.relative_to(ROOT / "src").as_posix()
            for path in (ROOT / "src/handoff").rglob("*.py")
        }
        assert (
            archive.read("handoff/registry/checkout-packages.json")
            == (ROOT / "qualification/checkout-packages.json").read_bytes()
        )
        assert not any(
            name.startswith(("qualification/e3/", "qualification/review/"))
            for name in archive.namelist()
        )
    audit((dist / "installer-runbook.md").read_text())
    commands = re.findall(
        r"```sh\n(.*?)\n```", (dist / "installer-runbook.md").read_text(), re.S
    )
    (
        setup,
        acquire,
        preflight,
        reader_check,
        create,
        sync,
        inputs,
        database,
        storage,
        foundations,
        cold,
        preparation,
        ledger,
        _enrolled,
        report,
    ) = commands
    assert "preview-root" in create and "sync-root" in sync

    venv = tmp_path / "venv"
    home = tmp_path / "home"
    home.mkdir()
    session = tmp_path / "session"
    session.mkdir(mode=0o700)
    env = {
        "HOME": str(home),
        "PATH": os.environ["PATH"],
        "LANG": "C.UTF-8",
        "INSTALL_ENV": str(venv),
        "INSTALLER_FILES": str(dist),
        "CHECKOUT_SESSION": str(session),
        **{
            key: os.environ[key]
            for key in ("UV_CACHE_DIR", "UV_OFFLINE")
            if key in os.environ
        },
    }
    for line in setup.splitlines():
        exercise(line, tmp_path, env)
    python = venv / "bin/python"
    site = subprocess.check_output(
        [
            python,
            "-I",
            "-c",
            "import handoff, importlib.util, pathlib, sysconfig; "
            "site = pathlib.Path(sysconfig.get_path('purelib')); "
            "assert pathlib.Path(handoff.__file__).is_relative_to(site); "
            "assert not importlib.util.find_spec('qualification.e3'); "
            "assert not importlib.util.find_spec('qualification.review'); "
            "assert not importlib.util.find_spec('tuf'); "
            "assert not importlib.util.find_spec('securesystemslib'); "
            "assert not importlib.util.find_spec('approvals'); "
            "assert not importlib.util.find_spec('pytest'); print(site)",
        ],
        cwd=tmp_path,
        env=env,
        text=True,
    )
    check_private_reader(python, tmp_path, env)
    site = Path(site.strip())
    assert (site / "handoff/registry/checkout-packages.json").read_bytes() == (
        ROOT / "qualification/checkout-packages.json"
    ).read_bytes()
    exercise(
        inputs,
        tmp_path,
        {**env, "INPUT_STAGE": "foundations"},
        refused="private session access",
    )
    for action in (
        create
        + "\n"
        + sync
        + "\n"
        + database
        + "\n"
        + storage
        + "\n"
        + foundations
        + "\n"
        + preparation
        + "\n"
        + ledger
    ).splitlines():
        exercise(action, tmp_path, env, refused="private session access")
    for action in report.splitlines():
        exercise(action, tmp_path, env, refused="Run intent unavailable")
    shutil.copyfile(ROOT / "tests/acquisition_wire.py", site / "acquisition_wire.py")
    (site / "sitecustomize.py").write_text(TRANSPORT)
    return session, env, acquire, preflight, _enrolled, reader_check, cold


def check_private_reader(python, directory, env):
    """Missing job credentials must stop the installed reader silently before I/O."""
    result = subprocess.run(
        [
            python,
            "-I",
            "-B",
            "-m",
            "handoff",
            "acquire-stream",
            "--workflow-status",
            "--descriptor",
            "private-canary",
            "--bundle",
            "private-canary",
        ],
        cwd=directory,
        env=env,
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 20 and not result.stdout and not result.stderr


def exercise(command, directory, env, *, refused=None):
    """Record measured process time and check the actual exit and safe output."""
    start = time.monotonic()
    result = subprocess.run(
        ["bash", "-ec", command],
        cwd=directory,
        env=env,
        text=True,
        capture_output=True,
        timeout=120,
    )
    print(f"{refused or command}: {time.monotonic() - start:.3f}s")  # noqa: T201
    if refused is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode == 1 and refused in result.stderr, result
        assert not result.stdout
        assert "Traceback" not in result.stderr
    return result.stdout


@contextmanager
def enrolled(session, monkeypatch, env, case="real"):
    """Build signed fixtures with ephemeral keys and route TLS to loopback."""
    enrollment = session / "enrollment"
    enrollment.mkdir()
    with (
        monkeypatch.context() as builder,
        checkout_registry(enrollment, builder, case) as (digest, port, cert),
    ):
        env.update(
            DESCRIPTOR_DIGEST=digest, FIXTURE_PORT=str(port), FIXTURE_CA=str(cert)
        )
        yield enrollment, resolve_approval(enrollment, digest)


def snapshots(directory):
    """Observe retained file identity as well as bytes."""
    return {
        path.relative_to(directory): (
            path.stat().st_ino,
            path.stat().st_mtime_ns,
            path.read_bytes(),
        )
        for path in directory.rglob("*")
        if path.is_file()
    }


def host_tools(directory, env):
    """Provide recorded local host replies and forbid other Docker verbs."""
    tools = directory / "tools"
    tools.mkdir()
    for name in ("jq", "flock", "tofu", "docker"):
        script = tools / name
        script.write_text(
            "#!/bin/bash\n"
            'case "$(basename "$0"):$*" in\n'
            '  tofu:"version -json") echo \'{"terraform_version":"1.13.10"}\' ;;\n'
            '  docker:--config*" --host unix:///var/run/docker.sock info --format {{.OSType}}") echo linux ;;\n'
            '  docker:--config*" --host unix:///var/run/docker.sock ps -a --filter label=io.x-k8s.kind.cluster=perfeng-c01-disposable --quiet") ;;\n'
            '  docker:--config*" --host unix:///var/run/docker.sock ps --format {{.Ports}}") ;;\n'
            '  *) touch "$(dirname "$0")/unexpected-host-call"; exit 1 ;;\n'
            "esac\n"
        )
        script.chmod(0o700)
    registry = directory / "registry"
    registry.mkdir(mode=0o700)
    env.update(
        PATH=f"{tools}:{env['PATH']}",
        KIND_REGISTRATIONS=str(registry),
        CHECKOUT_TARGET="perfeng/c01-disposable",
    )
    return registry


def check_vacancy(preflight, tmp_path, env):
    """Use real bind results on a fixture port independent of the host's checkout."""
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        env["PROBE_PORT"] = str(available.getsockname()[1])
    result = json.loads(exercise(preflight, tmp_path, env))
    assert result == {
        "checked": "vacancy",
        "owner": "Infrastructure",
        "result": "passed",
        "nextAction": "Verify private image access before reservation",
        "descriptor": env["DESCRIPTOR_DIGEST"],
        "target": "perfeng/c01-disposable",
    }
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        env["PROBE_PORT"] = str(occupied.getsockname()[1])
        exercise(preflight, tmp_path, env, refused="port 18459 unavailable")


@pytest.mark.integration
def test_clean_wheel_book(installed, tmp_path, monkeypatch, record_property):
    """Prove the installed producer's result is consumed by fresh preflight."""
    session, env, acquire, preflight, live, reader_check, cold = installed
    with enrolled(session, monkeypatch, env) as (enrollment, approval):
        retained = session / "anonymous"
        assert not retained.exists()
        receipt = {"descriptor": approval.descriptor, "bundle": approval.bundle}
        assert json.loads(exercise(acquire, tmp_path, env)) == receipt
        assert json.loads((retained / "receipt.json").read_bytes()) == receipt
        assert (
            retained / "approval-membership.json"
        ).read_bytes() == approval.membership_bytes
        assert (retained / "layout/descriptor.json").read_bytes() == (
            enrollment / "layout/descriptor.json"
        ).read_bytes()
        files = snapshots(retained)
        env["FIXTURE_PORT"] = "0"
        assert json.loads(exercise(acquire, tmp_path, env)) == receipt
        registry = host_tools(tmp_path, env)
        exercise(preflight, tmp_path, env, refused="reader enrollment")
        reader = enrollment / "control-plane-image-reader"
        reader.touch(mode=0o600)
        reader.write_text("synthetic private reader")
        check_vacancy(preflight, tmp_path, env)
        exercise(
            reader_check,
            tmp_path,
            env,
            refused="expected exactly one retained migration",
        )
        exercise(cold, tmp_path, env, refused="registered observer")
        exercise(
            live,
            tmp_path,
            env | {"WORKLOAD_WRITER": str(tmp_path / "absent")},
            refused="registered observer",
        )
        assert not list(registry.iterdir())
        assert not (tmp_path / "tools/unexpected-host-call").exists()
        assert snapshots(retained) == files
        record_property("adapter", "acquire-approved")
        record_property("revision", os.environ.get("GITHUB_SHA", "local"))
        exercise(
            acquire + " --resume-attempt 1", tmp_path, env, refused="invalid command"
        )
        exercise(preflight + " --drop-ack", tmp_path, env, refused="invalid command")


@pytest.mark.integration
@pytest.mark.parametrize(
    ("case", "diagnostic"),
    [
        ("missing-policy", "signed policy unavailable"),
        ("expired-policy", "[policy-freshness]"),
        ("unavailable-verifier", "restore the enrolled Cosign"),
        ("forged", "provenance verification failed"),
    ],
)
def test_clean_wheel_refuses_without_receipt(
    installed, tmp_path, monkeypatch, case, diagnostic
):
    """Refuse before committing any output when signed acquisition cannot finish."""
    session, env, acquire, _preflight, _live, *_ = installed
    with enrolled(
        session, monkeypatch, env, "forged" if case == "forged" else "real"
    ) as (enrollment, _):
        if case == "missing-policy":
            (enrollment / "policy.dsse.json").unlink()
        if case == "expired-policy":
            shutil.copyfile(
                enrollment / "expired-policy.dsse.json", enrollment / "policy.dsse.json"
            )
        if case == "unavailable-verifier":
            (enrollment / "cosign-linux-amd64").unlink()
        exercise(acquire, tmp_path, env, refused=diagnostic)
        assert sorted(path.name for path in session.iterdir()) == ["enrollment"]


def check_writer_excluded(route, capsys):
    """Help must reject the route itself, independent of missing flags or evidence."""
    from handoff.cli import main
    from handoff.installer import main as install

    for command in (main, install):
        assert command([route, "--help"]) == 1
        result = capsys.readouterr()
        assert "invalid command arguments" in result.err and not result.out
    if installed_root := os.environ.get("PERFENG_BOUNDARY_WHEEL"):
        result = subprocess.run(
            [sys.executable, "-P", "-m", "qualification.e3", route, "--help"],
            cwd=installed_root,
            env={"PYTHONPATH": installed_root},
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode == 1 and not result.stdout
        assert result.stderr.strip().endswith("No module named qualification.e3")


def test_foundation_writer_excluded(capsys):
    for route in ("foundation-sync", "workload-sync", "upgrade-console"):
        check_writer_excluded(route, capsys)


def test_shared_recovery_excluded(capsys):
    check_writer_excluded("resume-storage", capsys)


def test_storage_writer_excluded(capsys):
    check_writer_excluded("create", capsys)


def test_run_writer_excluded(capsys):
    check_writer_excluded("submit-run", capsys)
