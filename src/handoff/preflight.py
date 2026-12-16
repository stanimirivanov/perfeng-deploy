"""Read-only checks for an approved checkout before reservation or workload sync."""

import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import stat
import subprocess  # noqa: S404 -- handle bounded probe failures
from tempfile import TemporaryDirectory

from .canonical_json import parse_json
from handoff.delivery.checkout import approved_checkout
from handoff.errors import Refused
from .checkout_access import CONTEXT, Hold, call, need, read, registered_writer_config

__all__ = ["preflight"]


KUBECTL = "a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989"


def _tools() -> None:
    need(
        platform.system() == "Linux" and platform.machine() == "x86_64",
        "Infrastructure: use the Linux amd64 checkout host",
    )
    binary = shutil.which("kubectl")
    need(
        binary and hashlib.sha256(Path(binary).read_bytes()).hexdigest() == KUBECTL,
        "Infrastructure: stage the pinned kubectl v1.35.0 before continuing",
    )


def _reader(enrollment: Path) -> None:
    reader = enrollment / "control-plane-image-reader"
    diagnostic = (
        "Infrastructure: restore the private Control Plane image reader enrollment"
    )
    try:
        info = reader.lstat()
    except OSError as exc:
        raise Hold(diagnostic) from exc
    need(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_mode & 0o777 == 0o600
        and info.st_size > 0
        and os.access(reader, os.R_OK),
        diagnostic,
    )


def _fresh(target: str, temp: Path, enrollment: Path | None) -> None:
    if enrollment is not None:
        _reader(enrollment)
    need(
        re.fullmatch(r"perfeng/[a-z0-9-]+-disposable", target),
        "Infrastructure: select a disposable perfeng target",
    )
    for tool in ("docker", "tofu", "git", "jq", "flock", "bash"):
        need(shutil.which(tool), f"Infrastructure: install {tool} for registered kind")
    version = call(["tofu", "version", "-json"])
    need(
        version.returncode == 0
        and parse_json(version.stdout).get("terraform_version") == "1.13.10",
        "Infrastructure: stage OpenTofu 1.13.10",
    )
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
    _vacancy(target, temp)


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
        raise Hold(
            "Infrastructure: checkout port 18459 unavailable; choose a fresh host"
        ) from exc


def _live(session: Path, writer: Path, names: list[str], temp: Path) -> str:
    reg = parse_json((session / "workloads/registration.json").read_bytes())
    need(
        reg["context"] != CONTEXT,
        "Infrastructure: enroll an audited disposable checkout",
    )
    observer = registered_writer_config(
        reg, Path(reg["kubeconfig"]), temp, session / "enrollment"
    )
    observer_name = read(observer, "auth", "whoami")["status"]["userInfo"]["username"]
    need(
        observer_name == "system:serviceaccount:perf-platform:stage-observer",
        "Operations: restore the scoped stage observer",
    )
    k = registered_writer_config(reg, writer, temp, session / "enrollment")
    uid: str = read(k, "get", "namespace", "kube-system")["metadata"]["uid"]
    need(
        uid == reg["kubeSystemUid"],
        "Infrastructure: live target UID differs; recheck enrollment",
    )
    actor = read(k, "auth", "whoami")["status"]["userInfo"]["username"]
    need(
        actor == "system:serviceaccount:argocd:workload-sync",
        "Operations: supply the scoped workload-sync writer",
    )
    need(names, "Deploy: approved release has no workload Applications")
    for name in names:
        for verb in ("get", "patch"):
            permission = call(
                [
                    *k,
                    "-n",
                    "argocd",
                    "auth",
                    "can-i",
                    verb,
                    "applications.argoproj.io/" + name,
                ]
            )
            need(
                permission.returncode == 0 and permission.stdout.strip() == b"yes",
                f"Infrastructure: verify workload-sync {verb} permission on {name}",
            )
    return uid


def preflight(
    args: argparse.Namespace, *, check_reader: bool = False
) -> dict[str, str]:
    """Check the selected boundary without issuing grants or changing deployment state."""
    release = args.session / "anonymous"
    failure = (
        "Operations: restore the approved receipt, current policy and retained release"
    )
    try:
        descriptor = parse_json((release / "receipt.json").read_bytes())[
            "descriptor"
        ].split("@")[1]
        approved = approved_checkout(release, descriptor, args.session / "enrollment")
        result = {"descriptor": descriptor, "checked": "retained-release"}
        failure = "Infrastructure: check local tools and access to the selected host"
        _tools()
        with TemporaryDirectory() as tmp:
            if args.fresh_target is not None:
                _fresh(
                    args.fresh_target,
                    Path(tmp),
                    args.session / "enrollment" if check_reader else None,
                )
                result.update(checked="vacancy", target=args.fresh_target)
            elif args.live_writer:
                failure = "Infrastructure: restore the registered observer and scoped writer enrollment"
                names = [
                    a["name"]
                    for a in approved.index["applications"]
                    if a["stage"] == "workloads"
                ]
                uid = _live(args.session, args.live_writer, names, Path(tmp))
                result.update(checked="workload-access", targetUid=uid)
    except Refused as exc:
        if str(exc) == "policy outside freshness window":
            raise Hold(
                "Operations: renew the expired or not-yet-valid policy for this release"
            ) from exc
        raise Hold(failure) from exc
    except Hold as exc:
        if args.live_writer and ":" not in str(exc):
            raise Hold(
                f"Infrastructure: {exc}. Check enrollment and scoped access"
            ) from exc
        raise
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        subprocess.SubprocessError,
    ) as exc:
        raise Hold(failure) from exc
    return result
