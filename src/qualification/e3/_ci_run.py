"""Submit one CI Run per disposable session using the Control Plane replay contract."""

import argparse
from dataclasses import dataclass
import fcntl
import hashlib
import json
import subprocess  # noqa: S404 -- bounded curl with fixed destinations
import sys
import os
from pathlib import Path
import re
import time
from tempfile import TemporaryDirectory, NamedTemporaryFile
from urllib.parse import urlencode
from uuid import uuid4

import jwt

from handoff.canonical_json import encode, parse_json
from handoff.delivery.checkout import approved_checkout
from ._scope import Document, Hold, need
from ._run_gate import RunGate, ISSUER, API
from ._foundation import require_verdict


def _post(
    url: str, ca: Path, body: bytes, headers: dict[str, str]
) -> tuple[int, bytes]:
    with TemporaryDirectory() as temp:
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
    objects = [parse_json(raw) for raw in approved.members.values()]
    (config,) = [
        o["data"]
        for o in objects
        if o["kind"] == "ConfigMap" and "registry.json" in o.get("data", {})
    ]
    (entry,) = parse_json(config["registry.json"].encode())["entries"]
    policy = config["policies--checkout-smoke.json"].encode()
    meta = parse_json(policy)["metadata"]
    (sut,) = [
        a for a in approved.index["applications"] if a["name"].endswith("-sample-sut")
    ]
    (image,) = entry["candidateImages"]
    request = dict(
        testSuite=entry["testId"],
        catalogue=entry["catalogue"],
        profile=entry["profile"],
        candidate=dict(gitSha=sut["revision"], image=image),
        environment={k: entry["environment"][k] for k in ("id", "version", "sha256")},
        policy=dict(
            id=meta["name"],
            version=meta["version"],
            sha256=hashlib.sha256(policy).hexdigest(),
        ),
    )
    return dict(
        descriptor=stage.digest, target=gate.target, gateway=gate.trust, request=request
    )


def _save(path: Path, obj: Document, directory: int) -> None:
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(encode(obj))
            stream.flush()
            os.fsync(stream.fileno())
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)
    os.fsync(directory)


def _run_id(value: object) -> str:
    if isinstance(value, str) and re.fullmatch(
        r"perf-[0-9]{8}-[0-9]{6}-[0-9a-f]{8}", value
    ):
        return value
    raise Hold("invalid accepted Run ID")


@dataclass(frozen=True)
class Attempt:
    """One locked directory and its original persistent request."""

    state: Path
    directory: int
    saved: Document

    @property
    def digest(self) -> str:
        return hashlib.sha256(encode(self.saved)).hexdigest()

    @property
    def receipt(self) -> Path:
        return self.state / "accepted.json"

    def accepted_id(self) -> str:
        accepted = parse_json(self.receipt.read_bytes())
        need(
            accepted["intent"] == self.digest,
            "accepted Run differs from intent; inspect the original session",
        )
        return _run_id(accepted["runId"])


def _dispatch(gate: RunGate, attempt: Attempt, token: str, *, drop_ack: bool) -> str:
    saved = attempt.saved
    bound = saved["binding"]
    require_verdict(gate.stage, "run", gate.target)
    age = time.time() - saved["created"]
    need(
        0 <= age < 86400 - 60, "Run replay window closed; inspect the original binding"
    )
    status, raw = _post(
        API + "/v1/runs",
        gate.ca,
        encode(bound["request"]),
        {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
            "Idempotency-Key": saved["key"],
        },
    )
    need(status == 201, f"Run submission returned HTTP {status}; retain the attempt")
    if drop_ack:
        raise Hold("create acknowledgement dropped; resume with the same session")
    accepted = parse_json(raw)
    need(accepted["request"] == bound["request"], "accepted Run request differs")
    run_id = _run_id(accepted["id"])
    _save(attempt.receipt, dict(runId=run_id, intent=attempt.digest), attempt.directory)
    return run_id


def _resume(state: Path, directory: int, bound: Document) -> Attempt:
    saved = parse_json((state / "intent.json").read_bytes())
    original = saved["binding"]
    need(
        original == dict(bound, subject=original["subject"]),
        "saved Run release, target, Gateway, CI key or request differs; inspect original session",
    )
    need(
        type(saved["created"]) is int
        and isinstance(saved["key"], str)
        and re.fullmatch("checkout-[0-9a-f]{32}", saved["key"]),
        "invalid Run attempt; inspect the original session",
    )
    return Attempt(state, directory, saved)


def _locked(args: argparse.Namespace, gate: RunGate, parent: int) -> str:
    state = args.session / "ci-run"
    bound = _selection(gate)
    key = args.ci_key.read_bytes()
    bound["ciKeySha256"] = hashlib.sha256(key).hexdigest()
    if args.start:
        need(not state.exists(), "Run attempt exists; resume the original session")
        token, bound["subject"] = _identity(key, gate.ca)
        state.mkdir(mode=0o700)
        os.fsync(parent)
    else:
        need(
            (state / "intent.json").is_file(),
            "Run intent unavailable; recover the original session",
        )
    directory = os.open(state, os.O_DIRECTORY)
    try:
        if args.start:
            saved = dict(
                binding=bound, created=int(time.time()), key="checkout-" + uuid4().hex
            )
            _save(state / "intent.json", saved, directory)
            attempt = Attempt(state, directory, saved)
        else:
            attempt = _resume(state, directory, bound)
            if attempt.receipt.exists():
                return attempt.accepted_id()
            token, subject = _identity(key, gate.ca)
            need(
                subject == attempt.saved["binding"]["subject"],
                "saved Run principal differs; restore the original CI identity",
            )
        return _dispatch(gate, attempt, token, drop_ack=args.drop_ack)
    finally:
        os.close(directory)


def submit_run(args: argparse.Namespace) -> None:
    """Lock the existing session before checking the enrollment or opening an attempt."""
    parent = os.open(args.session, os.O_DIRECTORY)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX)
        with TemporaryDirectory() as temp:
            gate = RunGate.bind(args.session, args.ca, Path(temp))
            sys.stdout.write(_locked(args, gate, parent) + "\n")
    finally:
        os.close(parent)
