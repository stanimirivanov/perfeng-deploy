"""Verify the enrolled disposable Kubernetes API and snapshot its connection."""

from pathlib import Path
import re

from handoff.canonical_json import encode, parse_json
from ._scope import Document, need
from ._writer import read


def verified_connection(
    record: Document, enrollment: Path, tmp: Path
) -> tuple[list[str], Document]:
    context = record["context"]
    raw = read(
        ["kubectl", "--kubeconfig", record["kubeconfig"], "--context", context],
        "config",
        "view",
        "--minify",
        "--raw",
    )
    (cluster,) = raw["clusters"]
    conn = parse_json(
        (
            enrollment / "first-create" / (record["kubeSystemUid"] + ".cluster.json")
        ).read_bytes()
    )
    need(
        cluster["cluster"] == conn
        and set(conn) == {"server", "certificate-authority-data"}
        and re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", conn["server"])
        and raw["current-context"] == context,
        "Infrastructure connection differs from enrollment",
    )
    (user,) = raw["users"]
    need(
        set(user["user"]) == {"client-certificate-data", "client-key-data"},
        "expected inline Infrastructure certificate",
    )
    config = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [cluster],
        "users": [user],
        "current-context": context,
        "contexts": [
            {
                "name": context,
                "context": {"cluster": cluster["name"], "user": user["name"]},
            }
        ],
    }
    path = tmp / "infra.json"
    path.write_bytes(encode(config))
    k = [
        "kubectl",
        "--kubeconfig",
        str(path),
        "--context",
        context,
        "--request-timeout=8s",
    ]
    need(
        read(k, "get", "ns", "kube-system")["metadata"]["uid"]
        == record["kubeSystemUid"],
        "target UID differs",
    )
    return k, config
