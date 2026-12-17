"""Submit one CI Run per disposable session using the Control Plane replay contract."""

import argparse
import hashlib
import json
import subprocess  # noqa: S404 -- bounded curl with fixed destinations
import sys
from pathlib import Path
import time
from tempfile import TemporaryDirectory
from urllib.parse import urlencode
from uuid import uuid4

import jwt

from handoff.runs import Attempt, locked_session, selected_request
from handoff.canonical_json import parse_json
from handoff.delivery.checkout import approved_checkout
from ._scope import Document, Hold, need
from ._run_gate import RunGate, ISSUER, API
from ._foundation import require_verdict


def _post(
    url: str, ca: Path, body: bytes, headers: dict[str, str]
) -> tuple[int, bytes]:
    with TemporaryDirectory(dir=ca.parent) as temp:
        payload = Path(temp) / "body"
        payload.write_bytes(body)
        output = Path(temp) / "response"
        config = "".join(
            "header = " + json.dumps(k + ": " + v) + "\n" for k, v in headers.items()
        )
        response = subprocess.run(  # noqa: S603 -- no shell, fixed TLS destination
            [
                "/usr/bin/curl",
                "-qsS",
                "--noproxy",
                "*",
                "--max-time",
                "12",
                "--max-filesize",
                "65536",
                "--capath",
                temp,
                "--cacert",
                str(ca),
                "--config",
                "-",
                "--data-binary",
                "@" + str(payload),
                "--output",
                str(output),
                "--write-out",
                "%{http_code}",
                url,
            ],
            env={"LC_ALL": "C"},
            input=config.encode(),
            capture_output=True,
            check=True,
            timeout=15,
        )
        return int(response.stdout), output.read_bytes()


def _identity(key: bytes, ca: Path) -> tuple[str, str]:
    now = int(time.time())
    client = "perfeng-ci"
    endpoint = ISSUER + "/protocol/openid-connect/token"
    assertion = jwt.encode(
        dict(
            iss=client, sub=client, aud=endpoint, iat=now, exp=now + 50, jti=uuid4().hex
        ),
        key,
        algorithm="RS256",
    )
    form = urlencode(
        dict(
            client_id=client,
            grant_type="client_credentials",
            client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion=assertion,
        )
    ).encode()
    status, data = _post(
        endpoint,
        ca,
        form,
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    need(status == 200, "CI token exchange refused")
    token = parse_json(data)["access_token"]
    # The token comes directly from the TLS-authenticated issuer. The API validates it.
    claims = jwt.decode(token, options={"verify_signature": False})
    need(
        claims["iss"] == ISSUER and claims["azp"] == client and claims["sub"],
        "CI identity differs",
    )
    return token, claims["sub"]


def _selection(gate: RunGate) -> Document:
    stage = gate.stage
    approved = approved_checkout(stage.release, stage.digest, stage.enrollment)
    request = selected_request(approved)
    return dict(
        descriptor=stage.digest, target=gate.target, gateway=gate.trust, request=request
    )


def _dispatch(
    gate: RunGate, attempt: Attempt, token: str, subject: str, *, drop_ack: bool
) -> str:
    def send(key: str, body: bytes) -> tuple[int, bytes]:
        response = _post(
            API + "/v1/runs",
            gate.ca,
            body,
            {
                "Content-Type": "application/json",
                "Authorization": "Bearer " + token,
                "Idempotency-Key": key,
            },
        )
        if drop_ack and response[0] == 201:
            raise Hold("create acknowledgement dropped; resume with the same session")
        return response

    require_verdict(gate.stage, "run", gate.target)
    return attempt.exchange(subject, send)


def _locked(args: argparse.Namespace, gate: RunGate) -> str:
    state = args.session / "ci-run"
    bound = _selection(gate)
    key = args.ci_key.read_bytes()
    bound["ciKeySha256"] = hashlib.sha256(key).hexdigest()
    if args.start:
        need(
            not state.exists() and not state.is_symlink(),
            "Run attempt exists; resume the original session",
        )
        token, subject = _identity(key, gate.ca)
        bound["subject"] = subject
        attempt = Attempt.start(args.session, bound)
    else:
        attempt = Attempt.resume(args.session)
        if accepted := attempt.completed(bound):
            return accepted
        token, subject = _identity(key, gate.ca)
    return _dispatch(gate, attempt, token, subject, drop_ack=args.drop_ack)


def submit_run(args: argparse.Namespace) -> None:
    """Lock the existing session before checking the enrollment or opening an attempt."""
    with locked_session(args.session), TemporaryDirectory(dir=args.session) as temp:
        gate = RunGate.bind(args.session, args.ca, Path(temp))
        sys.stdout.write(_locked(args, gate) + "\n")
