"""Disposable E3 writer. Recovery always uses the installed read-only verify-stage."""

import argparse
import os
from pathlib import Path
import subprocess  # noqa: S404 -- fixed installer and kubectl commands
import sys
import tempfile

from handoff.canonical_json import parse_json
from handoff.installer import Connection, Target
from handoff.storage import ServerInput
from ._scope import Document, need, server_scope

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
    need(
        report["stage"] == "foundations" and report["descriptor"] == args.digest,
        "stage differs from requested release",
    )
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


def read(k: list[str], *args: str) -> Document:
    """Read a named Kubernetes control without forwarding its diagnostics."""
    reply = call([*k, *args, "-o", "json"])
    need(reply.returncode == 0, "could not verify writer or registered input")
    return parse_json(reply.stdout)


def deliver(
    args: argparse.Namespace, connection: Connection, scope: dict[str, str]
) -> None:
    """Consume the enrolled claim once and send the private manifest once."""
    k = connection.command()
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
    ServerInput(
        config=connection.path,
        package=args.package,
        trust=args.enrollment / "first-create",
        scope=scope,
    ).create(
        actor=actor,
        parameter=parameter,
        claim=claim,
    )
    sys.stdout.write(
        "Create acknowledged. Obtain independent Storage evidence before verification."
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
) -> Connection:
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
        observer = Path(reg["kubeconfig"])
        (cluster,) = parse_json(observer.read_bytes())["clusters"]
        return Connection.bind(
            CONTEXT, observer, writer, tmp, expected=cluster["cluster"]
        )
    return registered_writer_config(reg, writer, tmp, enrollment)


def registered_writer_config(
    reg: Document, writer: Path, tmp: Path, enrollment: Path
) -> Connection:
    """Require the Infrastructure registration and its UID-bound API and CA."""
    return Target.parse(reg).snapshot(Path(reg["kubeconfig"]), writer, tmp, enrollment)
