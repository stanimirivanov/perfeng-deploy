"""Clean laptop, recorded host tools and loopback transport for wheel checks."""

from contextlib import contextmanager
import json
import os
import shutil
from pathlib import Path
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
# Test-only execution evidence from the installed Python process, independent
# of the parent harness's optional Journey.observe call.
if (
    (execution_log := os.environ.get("WHEEL_FOUNDATION_LOG"))
    and Path(sys.argv[0]).name == "perfeng-install"
    and len(sys.argv) > 1
    and sys.argv[1] in ("sync-postgres", "sync-seaweedfs")
):
    scope = "original" if session == Path(os.environ["WHEEL_FOUNDATION_SESSION"]) else "snapshot"
    with Path(execution_log).open("a") as log:
        log.write(f"{sys.argv[1]}:{scope}\\n")
def guard(event, args):
    if event == "socket.connect" and args[1] == os.environ.get("RECORDED_API"):
        return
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
    if (root / "policies").exists():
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
        ["/bin/bash", "-ec", command],
        cwd=directory,
        env=env,
        text=True,
        capture_output=True,
        timeout=120,
    )
    print(f"{refused or command}: {time.monotonic() - start:.3f}s")  # noqa: T201
    if refused == "due inputs":
        assert result.returncode == 1 and not result.stderr, result.stderr
        assert json.loads(result.stdout)["eligible"] is False
    elif refused is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode == 1 and refused in result.stderr, result
        assert not result.stdout
        assert "Traceback" not in result.stderr
        if "[checkout-host]" in refused:
            assert "fresh shell" in result.stderr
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
    for tool in ("basename", "dirname", "touch", "kubectl"):
        (tools / tool).symlink_to(shutil.which(tool))
    for name in (
        "jq",
        "flock",
        "tofu",
        "docker",
        "git",
        "bash",
        "openssl",
        "psql",
        "curl",
    ):
        script = tools / name
        script.write_text(
            "#!/bin/bash\n"
            'echo "$(basename "$0")" >> "$(dirname "$0")/calls"\n'
            'case "$(basename "$0"):$*" in\n'
            '  curl:"--disable --version") printf "curl 8.5.0 linux\\nProtocols: http https\\nFeatures: SSL UnixSockets\\n" ;;\n'
            '  openssl:version) echo "OpenSSL 3.0.13" ;;\n'
            '  psql:--version) echo "psql (PostgreSQL) 17.4" ;;\n'
            '  git:--version) echo "git version 2.43.0" ;;\n'
            '  jq:--version) echo "jq-1.7" ;;\n'
            '  flock:--version) echo "flock from util-linux 2.39.3" ;;\n'
            '  bash:--version) echo "GNU bash, version 5.2.21" ;;\n'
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
        PATH=str(tools),
        PERFENG_SOPS=os.environ["PERFENG_TEST_SOPS"],
        KIND_REGISTRATIONS=str(registry),
        CHECKOUT_TARGET="perfeng/c01-disposable",
    )
    return registry


def check_missing_tools(preflight, directory, env):
    tools = directory / "tools"
    calls = tools / "calls"
    for name in (
        "curl",
        "openssl",
        "psql",
        "kubectl",
        "bash",
        "git",
        "jq",
        "flock",
        "docker",
        "tofu",
    ):
        path = tools / name
        saved = path.rename(directory / name)
        exercise(
            preflight,
            directory,
            env,
            refused=f"[checkout-host]: Infrastructure: stage {name}",
        )
        saved.rename(path)
        assert not list(Path(env["KIND_REGISTRATIONS"]).iterdir())
        assert not calls.exists()


def check_incompatible_tools(preflight, directory, env):
    tools = directory / "tools"
    calls = tools / "calls"
    kubectl = tools / "kubectl"
    original = kubectl.rename(directory / "kubectl")
    kubectl.symlink_to(tools / "jq")
    exercise(
        preflight,
        directory,
        env,
        refused="[checkout-host]: Infrastructure: stage kubectl v1.35.0",
    )
    original.replace(kubectl)
    wrong = directory / "wrong-sops"
    wrong.write_text("invalid pin")
    without = env.copy()
    without.pop("PERFENG_SOPS")
    for value in (
        None,
        "relative",
        str(directory / "absent"),
        str(wrong),
        str(tools / "jq"),
    ):
        exercise(
            preflight,
            directory,
            without if not value else env | {"PERFENG_SOPS": value},
            refused="[checkout-host]: Infrastructure: stage SOPS 3.13.3 and set PERFENG_SOPS",
        )
        assert not calls.exists()
    for name, old, new in (
        ("curl", "UnixSockets", "AsynchDNS"),
        ("openssl", "3.0.13", "1.1.1"),
        ("psql", "17.4", "16.4"),
        ("tofu", "1.13.10", "1.13.9"),
    ):
        path = tools / name
        original = path.read_text()
        path.write_text(original.replace(old, new))
        exercise(
            preflight,
            directory,
            env,
            refused=f"[checkout-host]: Infrastructure: stage {name}",
        )
        path.write_text(original)
        assert "docker" not in calls.read_text()
        calls.unlink()
    assert not list(Path(env["KIND_REGISTRATIONS"]).iterdir())


def check_vacancy(preflight, tmp_path, env, journey):
    """Use real bind results on a fixture port independent of the host's checkout."""
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        env["PROBE_PORT"] = str(available.getsockname()[1])
    calls = tmp_path / "tools/calls"
    reader = Path(env["CHECKOUT_SESSION"]) / "enrollment/control-plane-image-reader"
    original = reader.read_bytes()
    reader.write_bytes(b"x" * 8193)
    exercise(
        preflight,
        tmp_path,
        env,
        refused="[checkout-host]: Infrastructure: restore the private Control Plane image reader enrollment",
    )
    reader.write_bytes(original)
    check_missing_tools(preflight, tmp_path, env)
    check_incompatible_tools(preflight, tmp_path, env)
    assert not calls.exists()
    result = json.loads(exercise(preflight, tmp_path, env, journey=journey))
    journey.host = calls.read_text().splitlines()
    assert result == {
        "checked": "vacancy",
        "deferred": [
            "image-reader",
            "registered target and grants",
            "worker pull",
            "database login",
            "Gateway trust and Console login",
        ],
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
