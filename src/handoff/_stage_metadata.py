"""Read stage object identity through Kubernetes metadata-only named GETs."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
import os
from pathlib import Path
import re
from shutil import which
import subprocess  # noqa: S404 -- fixed read-only proxy and HTTP arguments
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from ._root_preview import Target
from .canonical_json import parse_json
from .errors import Refused

RESOURCES = {"Secret": "secrets", "ConfigMap": "configmaps"}
ACCEPT = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
NAME = r"[a-z0-9][a-z0-9.-]*"
PATHS = rf"^/api/v1/namespaces/(kube-system|{NAME}/(secrets|configmaps)/{NAME})$"
LIMIT = 1024 * 1024


@contextmanager
def metadata_reader(target: Target) -> Generator[Path]:
    """Scope a kubectl proxy to named reads on a private Unix socket."""
    # Go's regexp syntax has no negative lookahead. Accept only GET.
    with target_proxy(target, PATHS, r"^(.?|..|....+|[^G]..|.[^E].|..[^T])$") as socket:
        yield socket


@contextmanager
def target_proxy(target: Target, paths: str, reject_methods: str) -> Generator[Path]:
    """Open the existing scoped Kubernetes transport on a private Unix socket."""
    with TemporaryDirectory(prefix="perfeng-stage-", dir="/tmp") as directory:
        socket = Path(directory) / "api"
        argv = [
            "kubectl",
            "--kubeconfig",
            str(target.kubeconfig.resolve()),
            "--context",
            target.context,
            "--request-timeout=8s",
            "--cache-dir",
            directory,
            "proxy",
            "--unix-socket",
            str(socket),
            "--accept-paths",
            paths,
            "--reject-methods",
            reject_methods,
        ]
        try:
            with subprocess.Popen(  # noqa: S603 -- arguments fixed above
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={"PATH": os.environ.get("PATH", os.defpath), "HOME": directory},
            ) as proxy:
                try:
                    wait_for_socket(socket, proxy)
                    yield socket
                finally:
                    proxy.kill()
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused("cannot open the selected target metadata reader") from exc


def wait_for_socket(socket: Path, proxy: subprocess.Popen[bytes]) -> None:
    deadline = monotonic() + 8
    while not socket.is_socket():
        if proxy.poll() is not None or monotonic() >= deadline:
            raise Refused("cannot start the selected target metadata reader")
        sleep(0.02)


def object_path(kind: str, name: str, namespace: str) -> str:
    """Return the exact core API path for a supported requirement."""
    resource = RESOURCES.get(kind)
    if resource is None:
        raise Refused(
            "unsupported input kind; ask Deploy to qualify metadata observation"
        )
    if not re.fullmatch(NAME, namespace) or not re.fullmatch(NAME, name):
        raise Refused("invalid released object identity")
    return f"/api/v1/namespaces/{namespace}/{resource}/{name}"


def request_metadata(socket: Path, path: str) -> dict[str, object] | None:
    """Use only the metadata representation, with no full-object fallback."""
    executable = which("curl")
    if executable is None:
        raise Refused("install curl for metadata-only Kubernetes reads")
    try:
        result = subprocess.run(  # noqa: S603 -- fixed HTTP GET to the private proxy
            [
                executable,
                "--disable",
                "--silent",
                "--noproxy",
                "*",
                "--max-time",
                "10",
                "--max-filesize",
                str(LIMIT),
                "--unix-socket",
                str(socket),
                "--header",
                "Accept: " + ACCEPT,
                "--write-out",
                "\n%{http_code}",
                "http://localhost" + path,
            ],
            capture_output=True,
            check=True,
            timeout=12,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused(
            "metadata read failed; ask Infrastructure to check read access"
        ) from exc
    body, _, code = result.stdout.rpartition(b"\n")
    if code == b"404":
        status = parse_json(body)
        details = status.get("details")
        if (
            status.get("kind") == "Status"
            and status.get("reason") == "NotFound"
            and isinstance(details, dict)
            and details.get("name") == path.rsplit("/", 1)[-1]
        ):
            return None
    if code != b"200":
        raise Refused("metadata read refused; ask Infrastructure to check read access")
    obj = parse_json(body)
    meta = obj.get("metadata")
    if (
        set(obj) != {"apiVersion", "kind", "metadata"}
        or obj["apiVersion"] != "meta.k8s.io/v1"
        or obj["kind"] != "PartialObjectMetadata"
        or not isinstance(meta, dict)
    ):
        raise Refused("expected Kubernetes metadata-only response")
    return meta


def observe(
    socket: Path, path: str, name: str, namespace: str | None = None
) -> dict[str, str] | None:
    """Return only the current object's non-value UID and resourceVersion."""
    meta = request_metadata(socket, path)
    if meta is None:
        return None
    if (
        meta.get("name") != name
        or meta.get("namespace") != namespace
        or meta.get("deletionTimestamp") is not None
    ):
        raise Refused("object metadata identity changed or object is terminating")
    identity: dict[str, str] = {}
    for key in ("uid", "resourceVersion"):
        part = meta.get(key)
        if not isinstance(part, str) or not part or len(part) > 256:
            raise Refused("object metadata lacks a current UID or resource version")
        identity[key] = part
    return identity
