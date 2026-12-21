"""Clean laptop, recorded host tools and loopback transport for wheel checks."""

from contextlib import contextmanager
import json
import socket
import subprocess
import time

from checkout_fixtures import observed_registry
from handoff.trust import resolve_approval

# This runs inside the clean venv. Only the test transport and synthetic package
# selection are substituted. The launcher, approval checks and Cosign are real.
TRANSPORT = """
import os
import socket
import sys
from importlib import resources
from pathlib import Path
session = Path(os.environ["CHECKOUT_SESSION"])
port = int(os.environ.get("FIXTURE_PORT", "0"))
def guard(event, args):
    if event == "os.rename" and args[1] == str(session / "anonymous"):
        with (session.parent / "commits").open("a") as log:
            log.write("receipt\\n")
    if event == "socket.connect" and (not port or args[1] != ("127.0.0.1", port)):
        (session.parent / "unexpected-network").touch()
        raise PermissionError("offline fixture only")
    if event == "socket.sendto":
        (session.parent / "unexpected-network").touch()
        raise PermissionError("datagrams unavailable")

sys.addaudithook(guard)
if "FIXTURE_CA" in os.environ:
    from acquisition_wire import fixture_transport
    root = session / "enrollment"
    original = resources.files
    resources.files = lambda name: root / "policies" if name == "handoff.registry" else original(name)
    fixture_transport_context = fixture_transport(port, os.environ["FIXTURE_CA"])
    fixture_transport_context.__enter__()
if probe_port := os.environ.get("PROBE_PORT"):
    bind = socket.socket.bind
    def fixture_bind(sock, address):
        assert address == ("127.0.0.1", 18459)
        return bind(sock, (address[0], int(probe_port)))
    socket.socket.bind = fixture_bind
"""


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


def exercise(command, directory, env, *, refused=None, journey=None):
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
    if journey is not None:
        journey.observe(command, env, time.monotonic() - start, result)
    return result.stdout


@contextmanager
def enrolled(session, monkeypatch, env, case="real", *, installer=None):
    """Build signed fixtures with ephemeral keys and route TLS to loopback."""
    enrollment = session / "enrollment"
    enrollment.mkdir()
    with (
        monkeypatch.context() as builder,
        observed_registry(enrollment, builder, case, installer=installer) as (
            digest,
            port,
            cert,
            methods,
        ),
    ):
        env.update(
            DESCRIPTOR_DIGEST=digest, FIXTURE_PORT=str(port), FIXTURE_CA=str(cert)
        )
        yield enrollment, resolve_approval(enrollment, digest), methods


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
            'echo "$(basename "$0")" >> "$(dirname "$0")/calls"\n'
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


def check_vacancy(preflight, tmp_path, env, journey):
    """Use real bind results on a fixture port independent of the host's checkout."""
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        env["PROBE_PORT"] = str(available.getsockname()[1])
    calls = tmp_path / "tools/calls"
    assert not calls.exists()
    result = json.loads(exercise(preflight, tmp_path, env, journey=journey))
    journey.host = calls.read_text().splitlines()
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
