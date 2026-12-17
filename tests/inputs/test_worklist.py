"""Follow generated and external input obligations through fresh installer processes."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from acquisition_wire import certificate
from activation.session import enroll
from activation.stage import (
    CA,
    CANARY,
    FUTURE,
    GATE,
    OPTIONAL,
    SERVER,
    enroll_keys,
    install_claim,
    staged_release,
)
from .observer import UID


def release():
    selected = staged_release()
    for item in selected.deliveries["inputs"]:
        if item["name"] == CA:
            item["source"] = "generated"
    pod = next(
        record.manifest
        for record in selected.graph
        if record.manifest["metadata"]["name"] == "prepare"
    )
    container = pod["spec"]["containers"][0]
    container["env"] = [
        {"name": "CA", "valueFrom": {"configMapKeyRef": {"name": CA, "key": "ca.crt"}}}
    ]
    return selected


def session_for(checkout):
    source = Path(checkout[0])
    session = source / "one"
    session.mkdir(mode=0o700)
    for name in ("anonymous", "enrollment"):
        shutil.copytree(
            source, session / name, symlinks=True, ignore=shutil.ignore_patterns("one")
        )
    enroll(session, UID, checkout[1])
    return session


def plan(session, change="", *, eligible=False):
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from inputs.observer import inspect_session; raise SystemExit(inspect_session())",
            str(session),
        ],
        env={
            **os.environ,
            "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
            "OBSERVATION": change,
        },
        capture_output=True,
        timeout=45,
        text=True,
    )
    assert result.returncode == int(not eligible) and result.stdout, result.stderr
    assert CANARY not in result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["eligible"] is eligible
    assert report["targetUid"] == UID
    return {row["requirement"]["name"]: row for row in report["rows"]}, report[
        "refresh"
    ]


def generate_ca(tmp_path, session):
    pem = certificate(tmp_path, names="IP:127.0.0.1")
    original = pem.read_bytes()
    trust = session / "ca.crt"
    subprocess.run(
        ["openssl", "x509", "-in", pem, "-out", trust],
        check=True,
        capture_output=True,
        timeout=10,
    )
    return pem, original, trust


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [release], indirect=True)
def test_refresh_only_invalid_evidence_after_restart(checkout, tmp_path):
    session = session_for(checkout)
    pem, original, trust = generate_ca(tmp_path, session)
    rows, refresh = plan(session)
    assert rows[CA]["requirement"]["keys"] == [trust.name]
    assert rows[CA]["source"] == "generated"
    assert rows[SERVER]["source"] == "external"
    assert rows[GATE]["source"] == "controller"
    assert rows[FUTURE]["action"] == "defer"
    assert rows[OPTIONAL]["action"] == "preserve"
    names = (SERVER, CA, GATE)
    assert set(refresh) == {rows[name]["requirementDigest"] for name in names}
    keys = {name: ec.generate_private_key(ec.SECP256R1()) for name in names}
    enroll_keys(session / "enrollment", [(rows[name], keys[name]) for name in names])
    paths = {
        name: install_claim(session, rows[name], keys[name])
        for name in names
        if name != CA
    }
    unchanged = {path: path.read_bytes() for path in paths.values()}
    # A generated certificate and a successful delivery response alone cannot
    # satisfy the CA consumer. The owner checks the retained chain and SAN first.
    assert rows[CA]["evidenceScope"]["object"]["resourceVersion"] == "9"
    assert plan(session)[1] == [rows[CA]["requirementDigest"]]
    subprocess.run(
        ["openssl", "verify", "-CAfile", trust, "-verify_ip", "127.0.0.1", pem],
        check=True,
        capture_output=True,
        timeout=10,
    )
    install_claim(session, rows[CA], keys[CA])
    assert plan(session, eligible=True)[1] == []
    install_claim(session, rows[CA], keys[CA], claims={"iat": 1, "exp": 2})
    assert plan(session)[1] == [rows[CA]["requirementDigest"]]
    install_claim(session, rows[CA], keys[CA])
    assert plan(session, eligible=True)[1] == []
    assert plan(session, "new-version")[1] == [rows[CA]["requirementDigest"]]
    assert plan(session, "replaced")[1] == [rows[CA]["requirementDigest"]]
    assert pem.read_bytes() == original
    assert all(path.read_bytes() == raw for path, raw in unchanged.items())


@pytest.mark.integration
def test_missing_or_unobservable_inputs_never_request_signing(checkout):
    session = session_for(checkout)
    rows, refresh = plan(session, "absent")
    assert not refresh
    assert rows[GATE]["action"] == "check-controller"
    assert rows[SERVER]["action"] == "owner-delivery"
    rows, refresh = plan(session, "unavailable")
    assert not refresh and rows[SERVER]["action"] == "observe-again"
    assert not list((session / "evidence").iterdir())
