"""Single-send transport shared by scoped Kubernetes writers."""

from base64 import b64decode
import json
import os
from pathlib import Path
import re
import subprocess  # noqa: S404 -- bounded Kubernetes clients
from typing import Any
from .canonical_json import parse_json
from ._private import write_private
from ._validation import require_access as need

__all__ = ["send_claimed"]
Document = dict[str, Any]


def _call(
    args: list[str], data: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 -- fixed commands with private input
        args,
        input=data,
        env={"PATH": os.environ["PATH"], "HOME": "/nonexistent", "LANG": "C"},
        capture_output=True,
        timeout=90,
    )


def send_claimed(
    config: Path,
    namespace: str,
    claim: Document,
    route: str,
    manifest: bytes,
) -> None:
    """Seal the observed claim once. Any uncertain result requires independent recovery."""
    need(
        namespace == "perf-platform"
        and route
        in {
            "/api/v1/namespaces/perf-platform/secrets",
            "/apis/batch/v1/namespaces/perf-platform/jobs",
        },
        "unexpected destination for claim",
    )
    context = parse_json(config.read_bytes())["current-context"]
    k = [
        "kubectl",
        "--kubeconfig",
        str(config),
        "--context",
        context,
        "--request-timeout=8s",
    ]
    _seal_claim(k, namespace, claim["metadata"]["name"], claim)
    _post_once(config, route, manifest)


def _seal_claim(k: list[str], ns: str, name: str, claim: Document) -> None:
    """Only an acknowledged CAS changing the reviewed claim to immutable may dispatch."""
    meta = claim["metadata"]
    need(meta["name"] == name, "observed a different dispatch claim")
    patch = [
        {"op": "test", "path": "/metadata/" + field, "value": meta[field]}
        for field in ("uid", "resourceVersion")
    ]
    patch += [
        {"op": "test", "path": "/immutable", "value": False},
        {"op": "replace", "path": "/immutable", "value": True},
    ]
    spent = _call(
        [
            *k,
            "-n",
            ns,
            "patch",
            "configmap",
            name,
            "--type=json",
            "-p",
            json.dumps(patch),
            "-o",
            "json",
        ]
    )
    need(spent.returncode == 0, "claim not acknowledged; hold for independent recovery")
    acknowledged = parse_json(spent.stdout)
    need(
        acknowledged["metadata"]["uid"] == meta["uid"]
        and acknowledged["data"] == claim["data"]
        and acknowledged["immutable"] is True,
        "claim acknowledgement mismatch",
    )


def _post_once(config_path: Path, route: str, manifest: bytes) -> None:
    """Make one TLS POST without retries, redirects or response-body logging."""
    config = parse_json(config_path.read_bytes())
    cluster = config["clusters"][0]["cluster"]
    token = config["users"][0]["user"]["token"]
    need(
        isinstance(token, str) and re.fullmatch(r"[a-zA-Z0-9._~-]+", token),
        "invalid scoped writer token",
    )
    ca = config_path.with_name("ca.pem")
    write_private(ca, b64decode(cluster["certificate-authority-data"], validate=True))
    header = config_path.with_name("authorization")
    write_private(header, f"Authorization: Bearer {token}\n".encode("ascii"))
    reply = _call(
        [
            "curl",
            "--disable",
            "--silent",
            "--retry",
            "0",
            "--max-time",
            "8",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--cacert",
            str(ca),
            "--header",
            "@" + str(header),
            "--header",
            "Content-Type: application/json",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--data-binary",
            "@-",
            cluster["server"] + route,
        ],
        manifest,
    )
    need(
        reply.returncode == 0 and reply.stdout == b"201",
        "create unacknowledged; use read-only recovery",
    )
