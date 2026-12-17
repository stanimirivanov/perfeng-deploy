"""One rehearsal dispatch from an owner-provisioned disposable Job claim."""

import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from handoff.canonical_json import encode, parse_json
from ._scope import need
from ._writer import call, enrolled_writer_config, read
from handoff.dispatch import send_claimed

NS = "perf-platform"


def submit(args: argparse.Namespace) -> None:
    """Check the target, complete preparation verdict and exact owner grant before sealing."""
    claim_name = f"{args.action}-dispatch"
    expected_actor = f"system:serviceaccount:{NS}:{args.action}-writer"
    reg = parse_json(args.registration.read_bytes())
    with TemporaryDirectory() as tmp:
        connection = enrolled_writer_config(
            reg, args.writer, Path(tmp), args.enrollment
        )
        k = connection.command()
        actor = read(k, "auth", "whoami")["status"]["userInfo"]
        need(
            actor["username"] == expected_actor,
            f"expected the disposable {args.action} writer",
        )
        target = read(k, "get", "namespace", "kube-system")["metadata"]["uid"]
        need(target == reg["kubeSystemUid"], "writer target differs from registration")
        claim = read(k, "-n", NS, "get", "configmap", claim_name)
        need(
            claim.get("immutable") is False
            and claim["metadata"]["uid"] == args.claim_uid,
            "claim unavailable or spent; use read-only recovery",
        )
        preview = call(
            [
                sys.executable,
                "-m",
                "handoff",
                args.action,
                args.release,
                args.digest,
                "--check-guards",
                "--attempt",
                args.attempt,
                "--registration",
                args.registration,
                "--checkout-enrollment",
                args.enrollment,
                "--evidence",
                args.evidence,
            ]
        )
        need(preview.returncode == 0, "approval or preparation evidence unavailable")
        report = parse_json(preview.stdout)
        job = report.pop("job")
        del report["admission"]
        need(
            report["targetUid"] == target
            and claim["data"] == {**report, "writerUid": actor["uid"]},
            f"{args.action} authorization differs from current preview",
        )
        if args.check_only:
            return
        need(claim["metadata"]["name"] == claim_name, "different dispatch claim")
        send_claimed(
            connection.path,
            NS,
            claim,
            "/apis/batch/v1/namespaces/perf-platform/jobs",
            encode(job),
        )
