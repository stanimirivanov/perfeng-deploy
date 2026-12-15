"""Public CLI regression for the principal-scoped Run Management v1 replay."""

import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import jwt
import pytest

from qualification.e3 import run


def ci_session(tmp_path, monkeypatch):
    """Supply approved material and a CI principal."""
    session = tmp_path
    (session / "anonymous").mkdir()
    (session / "anonymous/receipt.json").write_text(
        '{"descriptor":"release@sha256:abc"}'
    )
    (session / "workloads").mkdir()
    (session / "workloads/registration.json").write_text("{}")
    key = session / "ci.pem"
    key.write_bytes(b"fixture")
    module = "qualification.e3._ci_run."
    entry = dict(
        candidateImages=["image"],
        catalogue="catalogue",
        profile="smoke",
        testId="checkout-api",
        environment=dict(id="id", version="1", sha256="digest"),
    )
    data = {
        "registry.json": json.dumps({"entries": [entry]}),
        "policies--checkout-smoke.json": json.dumps(
            {"metadata": {"name": "policy", "version": "1"}}
        ),
    }
    selected = SimpleNamespace(
        members={"cm": json.dumps({"kind": "ConfigMap", "data": data}).encode()},
        index={"applications": [dict(name="app-sample-sut", revision="sha")]},
    )
    monkeypatch.setattr(module + "approved_checkout", lambda *args: selected)
    monkeypatch.setattr(module + "enrolled", lambda *args: {"kubeSystemUid": "target"})
    monkeypatch.setattr(module + "_config", lambda *args: None)
    monkeypatch.setattr(jwt, "encode", lambda *args, **kwargs: "assertion")
    identity = {
        "iss": "https://issuer.checkout-439.test:18459/realms/checkout-439",
        "azp": "perfeng-ci",
        "sub": "ci",
    }
    monkeypatch.setattr(jwt, "decode", lambda *args, **kwargs: identity)
    return key, identity


def recorded_api(change, monkeypatch):
    """Model the principal-scoped idempotency response."""
    posts = []
    runs = {}
    rid = "perf-20261215-190602-a4ae954c"

    def transport(command, **kwargs):
        out = Path(command[command.index("--output") + 1])
        if "issuer." in command[-1]:
            out.write_text('{"access_token":"fixture"}')
            return SimpleNamespace(stdout=b"200")
        headers = kwargs["input"].decode().splitlines()
        (key_header,) = [h for h in headers if "Idempotency-Key:" in h]
        body = Path(command[command.index("--data-binary") + 1][1:]).read_bytes()
        posts.append((key_header, body))
        runs.setdefault(key_header, rid)
        out.write_text(
            json.dumps(
                {
                    "id": "invalid" if change == "bad-id" else runs[key_header],
                    "request": {}
                    if change == "different-request"
                    else json.loads(body),
                }
            )
        )
        return SimpleNamespace(stdout=b"201")

    monkeypatch.setattr(subprocess, "run", transport)
    return posts, runs, rid


@pytest.mark.parametrize(
    "change", ["resume", "expired", "principal", "different-request", "bad-id"]
)
def test_submit_run_recovers_original_acceptance(tmp_path, monkeypatch, capsys, change):
    """The first acceptance can disappear while one durable Run survives."""
    session = tmp_path
    key, identity = ci_session(tmp_path, monkeypatch)
    posts, runs, rid = recorded_api(change, monkeypatch)
    argv = [
        "submit-run",
        str(session),
        "--ca",
        str(session / "ca"),
        "--ci-key",
        str(key),
    ]
    assert run([*argv, "--drop-ack"]) == 1
    assert not (session / "ci-run/accepted.json").exists()
    if change == "expired":
        path = session / "ci-run/intent.json"
        path.write_text(json.dumps({**json.loads(path.read_bytes()), "created": 0}))
    if change == "principal":
        identity["sub"] = "other"
    assert run(argv) == int(change != "resume")
    if change == "resume":
        assert run(argv) == 0
        assert capsys.readouterr().out.splitlines() == [rid, rid]
    assert len(posts) == (1 if change in ("expired", "principal") else 2)
    assert len(set(posts)) == len(runs) == 1
