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

CONTEXT = "kind-perfeng-storage19-disposable"
CLAIM = "e3-server-dispatch"


class Hold(Exception):
    """No further domain sends are permitted."""


def need(condition, diagnostic):
    """Stop on an unverified precondition."""
    if not condition:
        raise Hold(diagnostic)


def call(args, data=None):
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


def stage(args):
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
    req = row["requirement"]
    need(
        len(req["keys"]) == 1 and not req["wholeObject"] and not req["optional"],
        "unexpected server key coverage",
    )
    return dict(
        descriptor=report["descriptor"],
        targetUid=report["targetUid"],
        requirementDigest=row["requirementDigest"],
        namespace=req["namespace"],
        secretName=req["name"],
        secretKey=req["keys"][0],
    )


def checked_config(reg, writer, tmp):
    """Bind the writer token to the independently registered observer's API and CA."""
    need(reg["context"] == CONTEXT, "only the dedicated disposable target is supported")
    config = parse_json(Path(reg["kubeconfig"]).read_bytes())
    given = parse_json(writer.read_bytes())
    need(
        config["current-context"] == given["current-context"] == CONTEXT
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
        context["name"] == CONTEXT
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
            {"name": CONTEXT, "context": {"cluster": cluster["name"], "user": "writer"}}
        ],
        "current-context": CONTEXT,
        "users": [{"name": "writer", "user": account["user"]}],
    }
    path = tmp / "writer.json"
    path.write_bytes(encode(config))
    return [
        "kubectl",
        "--kubeconfig",
        str(path),
        "--context",
        CONTEXT,
        "--request-timeout=8s",
    ]


def read(k, *args):
    """Read a named Kubernetes control without forwarding its diagnostics."""
    reply = call([*k, *args, "-o", "json"])
    need(reply.returncode == 0, "could not verify writer or registered input")
    return parse_json(reply.stdout)


def deliver(args, k, scope):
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
    meta = claim["metadata"]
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
            CLAIM,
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
        and acknowledged["data"] == expected
        and acknowledged["immutable"] is True,
        "claim acknowledgement mismatch",
    )
    post_secret(Path(k[2]), ns, manifest)
    sys.stdout.write(
        "Create acknowledged. Obtain independent Storage evidence before verification."
    )


def post_secret(config_path, namespace, manifest):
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
            cluster["server"] + "/api/v1/namespaces/" + namespace + "/secrets",
        ],
        manifest,
    )
    need(
        reply.returncode == 0 and reply.stdout == b"201",
        "create unacknowledged; use read-only recovery",
    )


def main():
    """Run the single disposable first-create adapter."""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "release",
        "enrollment",
        "registration",
        "evidence",
        "writer",
        "package",
    ):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--digest", required=True)
    args = parser.parse_args()
    try:
        reg = parse_json(args.registration.read_bytes())
        need(
            reg["context"] == CONTEXT,
            "only the dedicated disposable target is supported",
        )
        scope = stage(args)
        with tempfile.TemporaryDirectory() as tmp:
            deliver(args, checked_config(reg, args.writer, Path(tmp)), scope)
    except Hold as exc:
        sys.exit(str(exc))
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        sys.exit("Input or transport unverified; hold for independent recovery")


if __name__ == "__main__":
    main()
