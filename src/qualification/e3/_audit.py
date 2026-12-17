"""Operations' native Kubernetes audit check before binding the disposable writer."""

from argparse import Namespace
import hashlib
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile, TemporaryDirectory
from uuid import uuid4

from handoff.canonical_json import encode, parse_json
from ._scope import Document, enrolled, need
from ._writer import call, read, stage

NS = "perf-platform"
WRITER = "perfeng-e3-secret-writer"
POLICY = "/etc/kubernetes/qualification-audit-policy.json"
LOG = "/var/log/qualification-audit/audit.log"
REQUEST_TIMEOUT = "8s"


def output(command: list[str], data: bytes | None = None) -> bytes:
    """Require a bounded successful control command without forwarding its diagnostics."""
    result = call(list(command), data)
    need(result.returncode == 0, "disposable audit control failed")
    return result.stdout


def native_source(k: list[str], record: Document) -> list[str]:
    """Bind the audit process and mounted policy to the registered control-plane node."""
    need(
        read(k, "get", "namespace", "kube-system")["metadata"]["uid"]
        == record["kubeSystemUid"],
        "live cluster UID differs from enrollment",
    )
    node = record["clusterName"] + "-control-plane"
    pods = read(k, "-n", "kube-system", "get", "pod", "-l", "component=kube-apiserver")[
        "items"
    ]
    need(
        len(pods) == 1 and pods[0]["spec"]["nodeName"] == node,
        "expected one enrolled API server",
    )
    (container,) = pods[0]["spec"]["containers"]
    flags = container["command"]
    for key, value in (
        ("audit-log-mode", "blocking-strict"),
        ("audit-log-path", LOG),
        ("audit-policy-file", POLICY),
    ):
        need(
            [arg for arg in flags if arg.startswith("--" + key + "=")]
            == [f"--{key}={value}"],
            "API server audit configuration differs",
        )
    docker = ["docker", "--host", record["dockerHost"]]
    need(
        output([*docker, "info", "--format", "{{.ID}}"]).decode().strip()
        == record["daemonId"],
        "registered Docker daemon differs",
    )
    source = [*docker, "exec", node]
    raw = output([*source, "cat", POLICY])
    need(
        hashlib.sha256(raw).hexdigest() == record["qualification"]["auditPolicySha256"],
        "mounted audit policy differs",
    )
    return source


def witnessed(k: list[str], source: list[str], attempt: str | None = None) -> None:
    """Require a fresh body-free pair from the API server's actual audit stream."""
    nonce = "e3-" + uuid4().hex
    namespace = "kube-public" if attempt is None else NS
    uri = f"/api/v1/namespaces/{namespace}/secrets?dryRun=All&fieldManager=" + nonce
    secret = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": nonce, "namespace": namespace},
    }
    result = call([*k, "create", "--raw=" + uri, "-f", "-"], encode(secret))
    need(
        result.returncode == (0 if attempt is None else 1),
        "first-create dry run unexpected; keep the writer unbound and recheck admission",
    )
    rows = [
        parse_json(line)
        for line in output([*source, "tail", "-c", "2097152", LOG]).splitlines()
        if nonce.encode() in line and line.startswith(b"{")
    ]
    # kubectl appends its configured request timeout to raw API requests.
    events = [
        e for e in rows if e.get("requestURI") == uri + f"&timeout={REQUEST_TIMEOUT}"
    ]
    need(
        [e["stage"] for e in events] == ["RequestReceived", "ResponseComplete"]
        and events[0]["auditID"] == events[1]["auditID"]
        and events[0]["auditID"]
        and events[1]["responseStatus"]["code"] == (201 if attempt is None else 422)
        and (
            attempt is None
            or events[1]["annotations"]["e3-first-create/attempt"] == attempt
        )
        and all(
            e["level"] == "Metadata"
            and e["verb"] == "create"
            and "requestObject" not in e
            and "responseObject" not in e
            for e in events
        ),
        "fresh metadata audit pair unavailable",
    )


def grant(args: Namespace) -> None:
    """Bind only the released admission-constrained Role after live audit verification."""
    reg = parse_json(args.registration.read_bytes())
    record = enrolled(args.enrollment, reg)
    k = [
        "kubectl",
        "--kubeconfig",
        record["kubeconfig"],
        "--context",
        record["context"],
        f"--request-timeout={REQUEST_TIMEOUT}",
    ]
    with TemporaryDirectory() as private:
        raw = output(
            [*k, "config", "view", "--minify", "--flatten", "--raw", "-o", "json"]
        )
        config = parse_json(raw)
        (cluster,) = config["clusters"]
        conn = cluster["cluster"]
        need(
            set(conn) == {"server", "certificate-authority-data"}
            and re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", conn["server"])
            and config["current-context"] == record["context"],
            "unexpected admin connection",
        )
        snapshot = Path(private) / "config"
        snapshot.write_bytes(raw)
        k[2] = str(snapshot)
        scope = stage(args)
        need(
            scope["descriptor"] == args.digest
            and scope["targetUid"] == record["kubeSystemUid"]
            and scope["namespace"] == NS,
            "release stage differs from enrollment",
        )
        bind(k, record, conn, args.enrollment / "first-create", scope)


def pin_connection(directory: Path, uid: str, connection: Document) -> None:
    """Retain only the authenticated public cluster connection before issuing authority."""
    final = directory / (uid + ".cluster.json")
    with NamedTemporaryFile(dir=directory) as staged:
        staged.write(encode(connection))
        staged.flush()
        os.fsync(staged.fileno())
        try:
            os.link(staged.name, final)
        except FileExistsError:
            need(
                parse_json(final.read_bytes()) == connection,
                "enrolled connection differs",
            )


def bind(
    k: list[str],
    record: Document,
    connection: Document,
    directory: Path,
    scope: Document,
) -> None:
    """Check all enrolled controls on the same connection before creating the binding."""
    source = native_source(k, record)
    role = read(k, "-n", NS, "get", "role", "first-create")
    need(
        role["rules"]
        == [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["create"]}],
        "first-create Role differs",
    )
    account = read(k, "-n", NS, "get", "serviceaccount", WRITER)
    parameter = read(k, "-n", NS, "get", "configmap", "e3-first-create")
    need(
        parameter["immutable"] is True
        and parameter["data"]["actorUID"] == account["metadata"]["uid"]
        and parameter["data"]["actor"] == f"system:serviceaccount:{NS}:{WRITER}",
        "writer enrollment differs",
    )
    claim = read(k, "-n", NS, "get", "configmap", "e3-server-dispatch")
    need(
        claim.get("immutable") is False
        and claim["data"] == {**parameter["data"], **scope}
        and all(
            parameter["data"][key] == scope[key] for key in ("secretKey", "secretName")
        ),
        "unspent claim differs from approved SeaweedFS input",
    )
    assets = Path(__file__).resolve().parents[3] / "qualification/e3"
    for policy in ("first-create-policy.yaml", "server-dispatch-policy.yaml"):
        output([*k, "diff", "--server-side", "-f", str(assets / policy)])
    before = call(
        [
            *k,
            "-n",
            NS,
            "auth",
            "can-i",
            "create",
            "secrets",
            "--as=system:serviceaccount:" + NS + ":" + WRITER,
            "--as-group=system:serviceaccounts",
            "--as-group=system:serviceaccounts:" + NS,
            "--as-group=system:authenticated",
        ]
    )
    need(
        before.returncode == 1 and before.stdout.strip() == b"no",
        "writer must begin without Secret create access",
    )
    pin_connection(directory, record["kubeSystemUid"], connection)
    witnessed(k, source)
    # A type-checked policy can precede its binding in the admission cache.
    attempt = parameter["data"]["attempt"]
    need(isinstance(attempt, str) and attempt, "missing first-create attempt")
    witnessed(k, source, attempt)
    output(
        [
            *k,
            "-n",
            NS,
            "create",
            "rolebinding",
            WRITER,
            "--role=first-create",
            f"--serviceaccount={NS}:{WRITER}",
        ]
    )
