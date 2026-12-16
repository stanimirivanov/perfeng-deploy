"""Read-only probes and static connections for an enrolled disposable checkout."""

import os
from pathlib import Path
import re
import subprocess  # noqa: S404 -- bounded fixed tool probes
import sys
from typing import Any

from .canonical_json import encode, parse_json

__all__ = [
    "CONTEXT",
    "Document",
    "Hold",
    "call",
    "checked_config",
    "enrolled",
    "need",
    "read",
    "registered_writer_config",
]


Document = dict[str, Any]
CONTEXT = "kind-perfeng-storage19-disposable"


def need(condition: object, diagnostic: str) -> None:
    """Hold when a trusted precondition cannot be established."""
    if not condition:
        raise Hold(diagnostic)


class Hold(ValueError):
    """No effect or signing template may be produced."""


def enrolled(enrollment: Path, reg: Document) -> Document:
    """Resolve the independent Infrastructure registration by the Deploy target UID."""
    uid = reg["kubeSystemUid"]
    need(
        re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid),
        "invalid enrolled UID",
    )
    record = parse_json((enrollment / "first-create" / (uid + ".json")).read_bytes())
    cluster = record["clusterName"]
    need(
        re.fullmatch(r"perfeng-[a-z0-9-]+-disposable", cluster),
        "expected disposable checkout",
    )
    need(
        record["target"] == "perfeng/" + cluster.removeprefix("perfeng-")
        and record["context"] == reg["context"] == "kind-" + cluster
        and record["kubeSystemUid"] == uid
        and record["qualification"]["consumer"] == "perfeng-checkout",
        "registered checkout identity differs",
    )
    need(
        re.fullmatch(
            r"[a-f0-9]{64}", record["qualification"].get("auditPolicySha256", "")
        ),
        "registered checkout has no reviewed metadata audit",
    )
    return record


def call(
    args: list[str | Path], data: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    """Bound a direct invocation and keep process diagnostics private."""
    env = (
        None
        if args[0] == sys.executable
        else {"PATH": os.environ["PATH"], "HOME": "/nonexistent", "LANG": "C"}
    )
    return subprocess.run(  # noqa: S603 -- arguments are passed directly
        args,
        input=data,
        env=env,
        capture_output=True,
        timeout=90,
    )


def checked_config(
    reg: Document, writer: Path, tmp: Path, *, context_name: str = CONTEXT
) -> list[str]:
    """Bind the writer token to the independently registered observer's API and CA."""
    need(
        reg["context"] == context_name,
        "only the dedicated disposable target is supported",
    )
    config = parse_json(Path(reg["kubeconfig"]).read_bytes())
    given = parse_json(writer.read_bytes())
    need(
        config["current-context"] == given["current-context"] == context_name
        and given["clusters"] == config["clusters"],
        "writer connection differs from disposable target",
    )
    (cluster,) = config["clusters"]
    conn = cluster["cluster"]
    need(
        set(conn) == {"server", "certificate-authority-data"}
        and re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", conn["server"]),
        "expected a local verified TLS connection",
    )
    (context,) = config["contexts"]
    need(
        context["name"] == context_name
        and context["context"]["cluster"] == cluster["name"]
        and set(context["context"]) <= {"cluster", "user", "namespace"},
        "unexpected disposable context",
    )
    (account,) = given["users"]
    need(set(account["user"]) == {"token"}, "expected scoped writer token")
    config = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [cluster],
        "contexts": [
            {
                "name": context_name,
                "context": {"cluster": cluster["name"], "user": "writer"},
            }
        ],
        "current-context": context_name,
        "users": [{"name": "writer", "user": account["user"]}],
    }
    path = tmp / "writer.json"
    path.write_bytes(encode(config))
    return [
        "kubectl",
        "--kubeconfig",
        str(path),
        "--context",
        context_name,
        "--request-timeout=8s",
    ]


def read(k: list[str], *args: str) -> Document:
    """Read a named Kubernetes control without forwarding its diagnostics."""
    reply = call([*k, *args, "-o", "json"])
    need(reply.returncode == 0, "could not verify writer or registered input")
    return parse_json(reply.stdout)


def registered_writer_config(
    reg: Document, writer: Path, tmp: Path, enrollment: Path
) -> list[str]:
    """Require the Infrastructure registration and its UID-bound API and CA."""
    record = enrolled(enrollment, reg)
    expected = enrollment / "first-create" / (record["kubeSystemUid"] + ".cluster.json")
    k = checked_config(reg, writer, tmp, context_name=record["context"])
    (actual,) = parse_json(Path(k[2]).read_bytes())["clusters"]
    need(
        actual["cluster"] == parse_json(expected.read_bytes()),
        "writer connection differs from enrollment",
    )
    return k
