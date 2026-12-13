"""One rehearsal dispatch from an owner-provisioned disposable Job claim."""

import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from handoff.canonical_json import encode, parse_json
from ._scope import need
from ._writer import call, checked_config, post_once, read, seal_claim

NS = "perf-platform"
CLAIM = "database-roles-dispatch"
ACTOR = "system:serviceaccount:perf-platform:database-roles-writer"


def submit(args: argparse.Namespace) -> None:
    """Check the target, complete preparation verdict and exact owner grant before sealing."""
    reg = parse_json(args.registration.read_bytes())
    with TemporaryDirectory() as tmp:
        k = checked_config(reg, args.writer, Path(tmp))
        actor = read(k, "auth", "whoami")["status"]["userInfo"]
        need(
            actor["username"] == ACTOR, "expected the disposable database-roles writer"
        )
        target = read(k, "get", "namespace", "kube-system")["metadata"]["uid"]
        need(target == reg["kubeSystemUid"], "writer target differs from registration")
        claim = read(k, "-n", NS, "get", "configmap", CLAIM)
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
                "database-roles",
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
            "database-roles authorization differs from current preview",
        )
        seal_claim(k, NS, CLAIM, claim)
        post_once(
            Path(k[2]), "/apis/batch/v1/namespaces/perf-platform/jobs", encode(job)
        )
