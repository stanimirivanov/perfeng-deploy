"""Use the local Docker engine for the approval ceremony's offline Cosign process."""

import os
import platform
import re
import shutil
import subprocess  # noqa: S404 -- enrolled local Docker, no shell
from dataclasses import dataclass
from pathlib import Path

from handoff.errors import Refused

_IMAGE = re.compile(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}")
_PIN = "offline-verifier-image"
_HOST = "unix:///var/run/docker.sock"


def _image(enrollment: Path) -> str:
    try:
        image = (enrollment / _PIN).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise Refused(
            "read offline-verifier-image; ask Operations to enroll the reviewed local image digest"
        ) from exc
    if not _IMAGE.fullmatch(image):
        raise Refused(
            "invalid offline-verifier-image; ask Operations for the reviewed repository@sha256 reference"
        )
    return image


def _docker(command: list[str], failure: str, *, timeout: int = 15) -> bytes:
    try:
        return subprocess.run(  # noqa: S603 -- fixed Docker options and validated inputs
            command,
            env={"PATH": os.defpath},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused(failure) from exc


@dataclass(frozen=True)
class OfflineVerifier:
    """Run the exact approved verifier while passing only public attestation inputs."""

    docker: tuple[str, ...]
    image: str
    inputs: Path

    @classmethod
    def prepare(cls, enrollment: Path, inputs: Path) -> "OfflineVerifier":
        image = _image(enrollment)
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            raise Refused(
                "offline verifier host unsupported; use the enrolled Linux amd64 laptop"
            )
        if os.getuid() == 0 or os.getgid() == 0:
            raise Refused(
                "offline verifier requires an unprivileged operator; rerun as the enrolled laptop user"
            )
        docker = shutil.which("docker")
        if docker is None:
            raise Refused(
                "Docker client unavailable; ask Infrastructure to restore the approved local Docker setup"
            )
        config = inputs / "docker-config"
        config.mkdir()
        command = (docker, "--config", str(config), "--host", _HOST)
        _docker(
            [*command, "info", "--format", "{{.OSType}}"],
            "cannot read the local Docker engine; ask Infrastructure to restore the enrolled operator's access",
        )
        profile = _docker(
            [
                *command,
                "image",
                "inspect",
                "--format",
                "{{.Os}}/{{.Architecture}} {{json .Config.Volumes}}",
                image,
            ],
            "inspect offline verifier image failed; ask Operations to stage the enrolled digest locally",
        )
        if profile.strip() not in {b"linux/amd64 null", b"linux/amd64 {}"}:
            raise Refused(
                "offline verifier image has an unsupported platform or volumes; ask Operations for the reviewed image"
            )
        return cls(command, image, inputs)

    def run(self, args: list[str], bundle: Path, descriptor: Path) -> None:
        command = [
            *self.docker,
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "--no-healthcheck",
            "--workdir",
            "/",
            "--env",
            "HOME=/",
            "--entrypoint",
            "/cosign",
        ]
        files = {
            "/cosign": self.inputs / "cosign-linux-amd64",
            "/trusted-root.json": self.inputs / "trusted-root.json",
            "/attestation.json": bundle,
            "/descriptor.json": descriptor,
        }
        for dest, path in files.items():
            source = str(path.resolve())
            if any(char in source for char in ',\r\n"'):
                raise Refused(
                    "offline verifier mount path unsupported; select a simple local staging path"
                )
            command.extend(
                ["--mount", f"type=bind,source={source},target={dest},readonly"]
            )
        _docker(
            [*command, self.image, *args],
            "isolated offline Cosign verification failed; check the enrolled trust and candidate with Operations, or restore local isolation with Infrastructure",
            timeout=60,
        )
