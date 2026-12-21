"""Probe host tools, registration vacancy and reader presence without mutation."""

import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import stat
from subprocess import SubprocessError  # noqa: S404 -- bounded local version probes

from handoff.canonical_json import parse_json
from handoff.errors import Code, Refused
from handoff.storage import verify_sops
from ._checks import need
from ._probe import call

KUBECTL = "a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989"

_VERSIONS = {
    "curl": (["--disable", "--version"], rb"curl (\d+)\.(\d+)\.\d+"),
    "openssl": (["version"], rb"OpenSSL 3\.\d+\.\d+"),
    "psql": (["--version"], rb"psql \(PostgreSQL\) 17\.\d+"),
    "git": (["--version"], rb"git version 2\.\d+"),
    "jq": (["--version"], rb"jq-1\.\d+"),
    "flock": (["--version"], rb"flock from util-linux 2\.\d+"),
    "bash": (["--version"], rb"GNU bash, version 5\.\d+"),
}


def _curl(reply: bytes, version: re.Match[bytes]) -> bool:
    fields = {
        line.partition(b":")[0]: line.partition(b":")[2].split()
        for line in reply.splitlines()
    }
    return (
        (int(version[1]), int(version[2])) >= (7, 55)
        and {b"http", b"https"}.issubset(fields.get(b"Protocols", []))
        and {b"SSL", b"UnixSockets"}.issubset(fields.get(b"Features", []))
    )


def _remedy(tool: str) -> str:
    requirement = {
        "curl": "7.55.0 or later with HTTP, HTTPS, SSL and UnixSockets",
        "psql": "from the PostgreSQL 17 client package",
        "openssl": "3.x",
        "tofu": "1.13.10",
    }.get(tool, "from the approved toolchain")
    return f"Infrastructure: stage {tool} {requirement}"


def _version(tool: str) -> None:
    message = _remedy(tool)
    try:
        if tool == "tofu":
            reply = call([tool, "version", "-json"])
            need(
                reply.returncode == 0
                and parse_json(reply.stdout).get("terraform_version") == "1.13.10",
                message,
            )
            return
        args, pattern = _VERSIONS[tool]
        reply = call([tool, *args])
        version = re.match(pattern, reply.stdout)
        need(
            reply.returncode == 0
            and version
            and (tool != "curl" or _curl(reply.stdout, version)),
            message,
        )
    except (OSError, SubprocessError, ValueError) as exc:
        raise Refused(message, code=Code.HOST) from exc


def _storage() -> None:
    message = "Infrastructure: stage SOPS 3.13.3 and set PERFENG_SOPS to its absolute executable path"
    binary = Path(os.environ.get("PERFENG_SOPS", ""))
    try:
        need(
            binary.is_absolute()
            and binary.is_file()
            and os.access(binary, os.R_OK | os.X_OK),
            message,
        )
        verify_sops(binary)
    except (OSError, ValueError) as exc:
        raise Refused(message, code=Code.HOST) from exc


def tools() -> None:
    """Require the supported platform and pinned kubectl binary."""
    need(
        platform.system() == "Linux" and platform.machine() == "x86_64",
        "Infrastructure: use the Linux amd64 checkout host",
    )
    binary = shutil.which("kubectl")
    message = "Infrastructure: stage kubectl v1.35.0 from the approved toolchain"
    try:
        need(
            binary
            and Path(binary).is_file()
            and hashlib.sha256(Path(binary).read_bytes()).hexdigest() == KUBECTL,
            message,
        )
    except OSError as exc:
        raise Refused(message, code=Code.HOST) from exc


def _reader(reader: Path) -> None:
    diagnostic = (
        "Infrastructure: restore the private Control Plane image reader enrollment"
    )
    try:
        info = reader.lstat()
    except OSError as exc:
        raise Refused(diagnostic, code=Code.HOST) from exc
    need(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_mode & 0o777 == 0o600
        and 0 < info.st_size <= 8192
        and os.access(reader, os.R_OK),
        diagnostic,
    )


def fresh(target: str, temp: Path, reader: Path | None) -> None:
    """Check host vacancy before requesting a registration."""
    if reader is not None:
        _reader(reader)
    need(
        re.fullmatch(r"perfeng/[a-z0-9-]+-disposable", target),
        "Infrastructure: select a disposable perfeng target",
    )
    for tool in (*_VERSIONS, "tofu", "docker"):
        need(
            shutil.which(tool),
            _remedy(tool),
        )
    _storage()
    for tool in (*_VERSIONS, "tofu"):
        _version(tool)
    registry = Path(os.environ.get("KIND_REGISTRATIONS", ""))
    need(
        registry.is_absolute()
        and registry.resolve() == registry
        and registry.is_dir()
        and registry.stat().st_uid == os.getuid()
        and registry.stat().st_mode & 0o777 == 0o700
        and os.access(registry, os.R_OK | os.W_OK | os.X_OK),
        "Operations: select the private owned KIND_REGISTRATIONS directory with mode 0700",
    )
    reservation = registry / (target + ".json")
    need(
        not reservation.exists() and not reservation.is_symlink(),
        "Operations: target reserved; inspect the original registration",
    )
    try:
        _vacancy(target, temp)
    except (OSError, SubprocessError) as exc:
        raise Refused(
            "Infrastructure: restore local Linux Docker access", code=Code.HOST
        ) from exc


def _vacancy(target: str, temp: Path) -> None:
    docker = ["docker", "--config", str(temp), "--host", "unix:///var/run/docker.sock"]
    info = call([*docker, "info", "--format", "{{.OSType}}"])
    need(
        info.returncode == 0 and info.stdout.strip() == b"linux",
        "Infrastructure: restore local Linux Docker access",
    )
    nodes = call(
        [
            *docker,
            "ps",
            "-a",
            "--filter",
            "label=io.x-k8s.kind.cluster=" + target.replace("/", "-"),
            "--quiet",
        ]
    )
    need(
        nodes.returncode == 0 and not nodes.stdout.strip(),
        "Infrastructure: inspect existing kind nodes or Docker access",
    )
    ports = call([*docker, "ps", "--format", "{{.Ports}}"])
    need(
        ports.returncode == 0 and b":18459->" not in ports.stdout,
        "Infrastructure: check Docker mappings on port 18459",
    )
    try:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 18459))
    except OSError as exc:
        raise Refused(
            "Infrastructure: checkout port 18459 unavailable; choose a fresh host",
            code=Code.HOST,
        ) from exc
