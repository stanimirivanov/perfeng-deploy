"""Submit one CI Run per disposable session using the Control Plane replay contract."""

import argparse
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
from ._scope import Document, Hold, enrolled, need
from ._connection import verified_connection

ISSUER = "https://issuer.checkout-439.test:18459/realms/checkout-439"
EXCHANGE_PATH = "/realms/checkout-439/protocol/openid-connect/token"


def _post(
    host: str, path: str, ca: Path, body: bytes, headers: dict[str, str]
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
                "https://" + host + ".checkout-439.test:18459" + path,
            ],
            env={"LC_ALL": "C"},
            input=config.encode(),
            capture_output=True,
            check=True,
            timeout=15,
        )
        return int(response.stdout), output.read_bytes()


def _identity(args: argparse.Namespace, ca: Path) -> tuple[str, str]:
    now = int(time.time())
    client = "perfeng-ci"
    endpoint = ISSUER + "/protocol/openid-connect/token"
    assertion = jwt.encode(
        dict(
            iss=client, sub=client, aud=endpoint, iat=now, exp=now + 50, jti=uuid4().hex
        ),
        args.ci_key.read_bytes(),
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
        "issuer",
        EXCHANGE_PATH,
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


def _selection(session: Path) -> Document:
    release = session / "anonymous"
    enrollment = session / "enrollment"
    descriptor = parse_json((release / "receipt.json").read_bytes())[
        "descriptor"
    ].split("@")[1]
    approved = approved_checkout(release, descriptor, enrollment)
    reg = enrolled(
        enrollment, parse_json((session / "workloads/registration.json").read_bytes())
    )
    with TemporaryDirectory() as tmp:
        verified_connection(reg, enrollment, Path(tmp))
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
    return dict(descriptor=descriptor, target=reg["kubeSystemUid"], request=request)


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


def _dispatch(
    args: argparse.Namespace,
    directory: int,
    state: Path,
    bound: Document,
    token: str,
) -> str:
    intent = state / "intent.json"
    if not intent.exists():
        _save(
            intent,
            dict(
                binding=bound, created=int(time.time()), key="checkout-" + uuid4().hex
            ),
            directory,
        )
    saved = parse_json(intent.read_bytes())
    need(
        saved["binding"] == bound,
        "saved Run principal, release, target or request differs",
    )
    receipt = state / "accepted.json"
    if receipt.exists():
        return _run_id(parse_json(receipt.read_bytes())["runId"])
    age = time.time() - saved["created"]
    need(
        0 <= age < 86400 - 60, "Run replay window closed; inspect the original binding"
    )
    status, raw = _post(
        "api",
        "/v1/runs",
        args.ca,
        encode(bound["request"]),
        {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
            "Idempotency-Key": saved["key"],
        },
    )
    need(status == 201, f"Run submission returned HTTP {status}; retain the attempt")
    if args.drop_ack:
        raise Hold("create acknowledgement dropped; resume with the same session")
    accepted = parse_json(raw)
    need(accepted["request"] == bound["request"], "accepted Run request differs")
    run_id = _run_id(accepted["id"])
    _save(receipt, dict(runId=run_id), directory)
    return run_id


def submit_run(args: argparse.Namespace) -> None:
    """Bind the CI principal and approved request before the first POST or replay."""
    bound = _selection(args.session)
    ca = args.ca
    token, bound["subject"] = _identity(args, ca)
    state = args.session / "ci-run"
    state.mkdir(mode=0o700, exist_ok=True)
    parent = os.open(state.parent, os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    directory = os.open(state, os.O_DIRECTORY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        sys.stdout.write(_dispatch(args, directory, state, bound, token) + "\n")
    finally:
        os.close(directory)
