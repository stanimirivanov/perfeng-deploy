"""Disposable E3 writer. Recovery always uses the installed read-only verify-stage."""

import argparse
from base64 import b64decode, b64encode
import json
import os
from pathlib import Path
import subprocess  # noqa: S404 -- fixed installer and kubectl commands
import re
import sys
import tempfile

from handoff.canonical_json import encode, parse_json
from ._scope import Document, enrolled, need, server_scope

CONTEXT = "kind-perfeng-storage19-disposable"
CLAIM = "e3-server-dispatch"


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


def stage(args: argparse.Namespace) -> dict[str, str]:
    """Select the server input only from the authenticated foundation verdict."""
    run = call(
        [
            sys.executable,
            "-m",
            "handoff",
            "verify-stage",
            args.release,
            args.digest,
            "--checkout-enrollment",
            args.enrollment,
            "--registration",
            args.registration,
            "--stage",
            "foundations",
            "--evidence",
            args.evidence,
        ]
    )
    need(run.returncode in (0, 1) and run.stdout, "stage verification unavailable")
    report = parse_json(run.stdout)
    rows = [
        r
        for r in report["rows"]
        if r["requirement"]["kind"] == "Secret"
        and r["requirement"]["stage"] == "foundations"
        and r["requirement"]["role"] == "Storage and Operations"
        and any(
            c["name"] == "seaweedfs" and c["kind"] == "StatefulSet"
            for c in r["requirement"]["consumers"]
        )
    ]
    need(len(rows) == 1, "missing or ambiguous released server input")
    row = rows[0]
    need(
        row.get("remediation")
        == "required object absent; follow the released owner procedure"
        and row["status"] == "blocked",
        "use read-only recovery for an existing or uncertain object",
    )
    return server_scope(report, row)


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


def deliver(args: argparse.Namespace, k: list[str], scope: dict[str, str]) -> None:
    """Consume the enrolled claim once and send the private manifest once."""
    ns = scope["namespace"]
    need(ns == "perf-platform", "namespace outside the enrolled admission binding")
    cluster = read(k, "get", "namespace", "kube-system")
    need(
        scope["targetUid"] == cluster["metadata"]["uid"],
        "writer target differs from stage",
    )
    actor = read(k, "auth", "whoami")["status"]["userInfo"]
    parameter = read(k, "-n", ns, "get", "configmap", "e3-first-create")
    claim = read(k, "-n", ns, "get", "configmap", CLAIM)
    with args.package.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    need(len(raw) <= 1024 * 1024, "oversized private package")
    private = parse_json(raw)
    expected = {
        **scope,
        "actor": actor["username"],
        "actorUID": actor["uid"],
        "attempt": parameter["data"]["attempt"],
        "packageVersion": private["packageVersion"],
    }
    need(
        parameter["immutable"] is True
        and parameter["data"]
        == {
            key: expected[key]
            for key in (
                "actor",
                "actorUID",
                "attempt",
                "packageVersion",
                "secretName",
                "secretKey",
            )
        }
        and claim["data"] == expected
        and claim.get("immutable") is False,
        "attempt unavailable, spent or outside approved scope",
    )
    need(
        private["scope"] == scope and set(private["files"]) == {scope["secretKey"]},
        "private package differs from the enrolled requirement",
    )
    content = private["files"][scope["secretKey"]]
    need(
        isinstance(content, str)
        and bool(parse_json(content.encode()).get("identities")),
        "invalid private server configuration",
    )
    manifest = encode(
        dict(
            apiVersion="v1",
            kind="Secret",
            immutable=True,
            type="Opaque",
            metadata=dict(
                namespace=ns,
                name=scope["secretName"],
                annotations={"perfeng.io/attempt": expected["attempt"]},
            ),
            data={scope["secretKey"]: b64encode(content.encode()).decode()},
        )
    )
    seal_claim(k, ns, CLAIM, claim)
    post_once(Path(k[2]), "/api/v1/namespaces/" + ns + "/secrets", manifest)
    sys.stdout.write(
        "Create acknowledged. Obtain independent Storage evidence before verification."
    )


def seal_claim(k: list[str], ns: str, name: str, claim: Document) -> None:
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
    spent = call(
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


def post_once(config_path: Path, route: str, manifest: bytes) -> None:
    """Make one TLS POST without retries, redirects or response-body logging."""
    config = parse_json(config_path.read_bytes())
    cluster = config["clusters"][0]["cluster"]
    token = config["users"][0]["user"]["token"]
    need(
        isinstance(token, str) and re.fullmatch(r"[a-zA-Z0-9._~-]+", token),
        "invalid scoped writer token",
    )
    ca = config_path.with_name("ca.pem")
    ca.write_bytes(b64decode(cluster["certificate-authority-data"], validate=True))
    header = config_path.with_name("authorization")
    header.write_text("Authorization: Bearer " + token + "\n")
    reply = call(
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


def create(args: argparse.Namespace) -> None:
    """Submit the disposable first create after checking target and stage."""
    reg = parse_json(args.registration.read_bytes())
    with tempfile.TemporaryDirectory() as tmp:
        k = enrolled_writer_config(reg, args.writer, Path(tmp), args.enrollment)
        scope = stage(args)
        need(
            scope["targetUid"] == reg["kubeSystemUid"],
            "stage differs from enrolled UID",
        )
        deliver(args, k, scope)


def enrolled_writer_config(
    reg: Document, writer: Path, tmp: Path, enrollment: Path
) -> list[str]:
    """Bind the writer snapshot to the registered disposable API before using it."""
    context = reg["context"]
    if context == CONTEXT:
        # The original single-node qualification has its own verified target fixture.
        lab = parse_json(
            (enrollment / "first-create" / "storage-lab.json").read_bytes()
        )
        need(
            lab == {"context": CONTEXT, "kubeSystemUid": reg["kubeSystemUid"]},
            "original lab UID differs from enrollment",
        )
        return checked_config(reg, writer, tmp)
    return registered_writer_config(reg, writer, tmp, enrollment)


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
