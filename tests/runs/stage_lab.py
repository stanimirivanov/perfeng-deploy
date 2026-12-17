"""Run the public stage verifier with synthetic release, owner and metadata inputs."""

from contextlib import redirect_stdout, redirect_stderr, nullcontext
import io
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import time

from cryptography.hazmat.primitives.asymmetric import ec
import jwt

from handoff.cli import main
from ci_transport import UID, ci_session, recorded_api

REPORTING = "perfeng-s3-uploader-auth"


class StageLab:
    def __init__(self, root, patch):
        self.root = root
        self.change = ""
        self.exchanges = 0
        self.stages = []
        self.key, self.identity, selected = ci_session(root)
        self.args = [
            "submit-run",
            str(root),
            "--ci-key",
            str(self.key),
            "--ca",
            str(root / "ca"),
        ]
        self.gateway = root / "enrollment/first-create" / (UID + ".gateway.json")
        self.evidence = root / "run/evidence"
        self.evidence.mkdir(parents=True)
        self.objects = {}
        self.posts, self.effects, self.rid = [], {}, "perf-20261215-190602-a4ae954c"
        rows = []
        for name, stage in [("runtime", "workloads"), (REPORTING, "run")]:
            rows.append(
                dict(
                    name=name,
                    namespace="perf-generators",
                    kind="Secret",
                    role="Storage",
                    stage=stage,
                    deadline=stage,
                    consumers=[dict(stage=stage, optional=False)],
                )
            )
            self.objects[name] = dict(
                name=name, namespace="perf-generators", uid=name, resourceVersion="7"
            )
        selected.handoff = dict(requirements=rows, controllerReadiness=[])
        selected.stages = ["workloads", "run"]
        selected.approval = SimpleNamespace(policy_bytes=b"policy")
        self.selected = selected
        self.attach(patch)
        self.owner = ec.generate_private_key(ec.SECP256R1())
        self.sign("workloads")
        self.sign("run")
        self.stages.clear()

    def attach(self, patch):
        selected = self.selected
        module = "qualification.e3._ci_run."
        patch.setattr(module + "approved_checkout", lambda *a: selected)
        recorded_api(patch, self)
        module = "handoff._stage_verifier."
        patch.setattr(module + "approved_checkout", lambda *a: selected)
        patch.setattr(module + "resolve_approval", lambda *a, **kw: selected.approval)
        patch.setattr(
            subprocess,
            "Popen",
            lambda *a, **kw: nullcontext(SimpleNamespace(kill=lambda: None)),
        )
        patch.setattr(Path, "is_socket", lambda path: True)

    def metadata(self, command):
        name = command[-1].split("/")[-1]
        meta = self.objects.get(name)
        if name == "kube-system":
            meta = dict(name=name, uid=UID, resourceVersion="1")
        if meta is None:
            data = dict(kind="Status", reason="NotFound", details=dict(name=name))
            return SimpleNamespace(stdout=json.dumps(data).encode() + b"\n404")
        data = dict(
            apiVersion="meta.k8s.io/v1", kind="PartialObjectMetadata", metadata=meta
        )
        return SimpleNamespace(stdout=json.dumps(data).encode() + b"\n200")

    def verify(self, cmd):
        args = [str(x) for x in cmd[cmd.index("verify-stage") :]]
        self.stages.append(args[args.index("--stage") + 1])
        with (
            io.TextIOWrapper(io.BytesIO()) as output,
            redirect_stdout(output),
            redirect_stderr(io.StringIO()),
        ):
            status = main(args)
            return subprocess.CompletedProcess(
                cmd, status, stdout=output.buffer.getvalue()
            )

    def report(self, stage):
        result = self.verify(
            [
                "verify-stage",
                self.root / "anonymous",
                "sha256:abc",
                "--checkout-enrollment",
                self.root / "enrollment",
                "--stage",
                stage,
                "--registration",
                self.root / "workloads/registration.json",
                "--evidence",
                self.root / stage / "evidence",
            ]
        )
        return json.loads(result.stdout)

    def sign(self, stage, *, expired=False, foreign_target=False):
        for row in self.report(stage)["rows"]:
            if row["status"] == "future":
                continue
            claims = row["evidenceJWT"]
            if foreign_target and row["requirement"]["name"] == REPORTING:
                from base64 import urlsafe_b64encode
                from hashlib import sha256

                scope = {**row["evidenceScope"], "targetUid": "foreign"}
                raw = (json.dumps(scope, sort_keys=True, indent=2) + "\n").encode()
                claims["sub"] = "ni:///sha-256;" + urlsafe_b64encode(
                    sha256(raw).digest()
                ).decode().rstrip("=")
            jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.owner.public_key()))
            jwk.update(kid=claims["iss"], alg="ES256", use="sig")
            (self.root / "enrollment/stage-owner-jwks.json").write_text(
                json.dumps(dict(keys=[jwk]))
            )
            name = row["requirementDigest"][7:]
            path = self.root / stage / "evidence" / (name + ".jwt")
            path.parent.mkdir(exist_ok=True)
            now = int(time.time())
            stale = expired and row["requirement"]["name"] == REPORTING
            path.write_text(
                jwt.encode(
                    dict(**claims, iat=now - 60, exp=now + (-1 if stale else 900)),
                    self.owner,
                    algorithm="ES256",
                    headers={"typ": "perfeng-stage-evidence+jwt"},
                )
            )
            if row["requirement"]["name"] == REPORTING:
                self.reporting = path


def resume_in_child(lab, output):
    """Recreate only the transport doubles in a new interpreter."""
    from qualification.e3 import run
    from pytest import MonkeyPatch

    with MonkeyPatch.context() as patch, redirect_stdout(io.StringIO()) as capture:
        lab.attach(patch)
        status = run([*lab.args, "--resume"])
        output.send((status, capture.getvalue(), lab.posts, lab.effects))
