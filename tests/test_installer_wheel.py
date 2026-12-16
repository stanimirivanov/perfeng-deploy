"""Exercise the first book section through the installed launcher outside the tree."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
from zipfile import ZipFile

import pytest

from checkout_fixtures import checkout_registry
from handoff.trust import resolve_approval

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


@pytest.fixture
def installed(tmp_path):
    """Build the wheel, match the checked-in lock and run the book's setup."""
    dist = tmp_path / "dist"
    requirements = ROOT / "installer-requirements.txt"
    exported = subprocess.check_output(
        [
            "uv",
            "export",
            "--locked",
            "--no-default-groups",
            "--no-emit-project",
            "--no-header",
            "--format",
            "requirements.txt",
            "--quiet",
        ],
        cwd=ROOT,
    )
    assert exported == requirements.read_bytes()
    assert os.environ.get("PERFENG_TEST_COSIGN"), (
        "stage the pinned Cosign for the installed test"
    )
    subprocess.run(
        ["uv", "build", "--wheel", "--no-sources", "--out-dir", str(dist)],
        cwd=ROOT,
        check=True,
        timeout=120,
    )
    shutil.copyfile(requirements, dist / requirements.name)
    (wheel,) = dist.glob("*.whl")
    with ZipFile(wheel) as archive:
        assert not any(
            name.startswith("qualification/e3/") for name in archive.namelist()
        )
    commands = re.findall(
        r"```sh\n(.*?)\n```", (ROOT / "docs/installer-runbook.md").read_text(), re.S
    )
    setup, acquire, preflight, _enrolled = commands[:4]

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
            "assert not importlib.util.find_spec('pytest'); print(site)",
        ],
        cwd=tmp_path,
        env=env,
        text=True,
    )
    site = Path(site.strip())
    shutil.copyfile(ROOT / "tests/acquisition_wire.py", site / "acquisition_wire.py")
    (site / "sitecustomize.py").write_text(TRANSPORT)
    return session, env, acquire, preflight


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
            '  *) touch "$CHECKOUT_SESSION/unexpected-host-call"; exit 1 ;;\n'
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
        "descriptor": env["DESCRIPTOR_DIGEST"],
        "target": "perfeng/c01-disposable",
    }
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        env["PROBE_PORT"] = str(occupied.getsockname()[1])
        exercise(preflight, tmp_path, env, refused="port 18459 unavailable")


@pytest.mark.integration
def test_clean_wheel_book(installed, tmp_path, monkeypatch):
    """Prove the installed producer's result is consumed by fresh preflight."""
    session, env, acquire, preflight = installed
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
        assert not list(registry.iterdir())
        assert not (session / "unexpected-host-call").exists()
        assert snapshots(retained) == files
        exercise(
            acquire + " --resume-attempt 1", tmp_path, env, refused="invalid command"
        )
        exercise(
            preflight + " --drop-create-reply", tmp_path, env, refused="invalid command"
        )


@pytest.mark.integration
@pytest.mark.parametrize(
    ("case", "diagnostic"),
    [
        ("missing-policy", "signed policy unavailable"),
        ("expired-policy", "outside freshness window"),
        ("unavailable-verifier", "restore the enrolled Cosign"),
        ("forged", "provenance verification failed"),
    ],
)
def test_clean_wheel_refuses_without_receipt(
    installed, tmp_path, monkeypatch, case, diagnostic
):
    """Refuse before committing any output when signed acquisition cannot finish."""
    session, env, acquire, _preflight = installed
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
