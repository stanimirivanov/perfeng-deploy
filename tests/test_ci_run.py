"""Public CLI regression for the principal-scoped Run Management v1 replay."""

import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import jwt
import pytest

from qualification.e3 import run


UID = "01234567-89ab-cdef-0123-456789abcdef"
NAME = "perfeng-independent-disposable"
CONNECTION = {"server": "https://127.0.0.1:39105", "certificate-authority-data": "Y2E="}


def enroll_target(session):
    """Provide distinct session registration and Infrastructure-owned bindings."""
    registration = {"context": "kind-" + NAME, "kubeSystemUid": UID}
    (session / "workloads/registration.json").write_text(json.dumps(registration))
    enrolled = session / "enrollment/first-create"
    enrolled.mkdir(parents=True)
    record = dict(
        registration,
        target="perfeng/independent-disposable",
        clusterName=NAME,
        qualification={"consumer": "perfeng-checkout", "auditPolicySha256": "a" * 64},
        kubeconfig=str(session / "infra"),
    )
    (enrolled / (UID + ".json")).write_text(json.dumps(record))
    (enrolled / (UID + ".cluster.json")).write_text(json.dumps(CONNECTION))


def kubernetes(command, change):
    """Return one minified config and observe the namespace via the verified snapshot."""
    if "view" in command:
        connection = CONNECTION.copy()
        if change == "endpoint":
            connection["server"] = "https://127.0.0.1:39106"
        if change == "ca":
            connection["certificate-authority-data"] = "b3RoZXI="
        result = {
            "current-context": "kind-" + NAME,
            "clusters": [{"name": NAME, "cluster": connection}],
            "users": [
                {
                    "name": "infra",
                    "user": {
                        "client-certificate-data": "Yw==",
                        "client-key-data": "aw==",
                    },
                }
            ],
        }
    else:
        assert command[-5:] == ["get", "ns", "kube-system", "-o", "json"]
        snapshot = json.loads(
            Path(command[command.index("--kubeconfig") + 1]).read_bytes()
        )
        assert snapshot["clusters"][0]["cluster"] == CONNECTION
        result = {
            "metadata": {
                "uid": "fedcba98-7654-3210-fedc-ba9876543210"
                if change == "uid"
                else UID
            }
        }
    return subprocess.CompletedProcess(command, 0, stdout=json.dumps(result).encode())


def ci_session(tmp_path, monkeypatch):
    """Supply approved material and a CI principal."""
    session = tmp_path
    (session / "anonymous").mkdir()
    (session / "anonymous/receipt.json").write_text(
        '{"descriptor":"release@sha256:abc"}'
    )
    (session / "workloads").mkdir()
    enroll_target(session)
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
        if command[0] == "kubectl":
            return kubernetes(command, change)
        assert change not in ("endpoint", "uid", "ca"), "unexpected outbound CI request"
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


@pytest.mark.parametrize(
    "mismatch",
    [
        ("uid", "target UID differs"),
        ("endpoint", "Infrastructure connection differs"),
        ("ca", "Infrastructure connection differs"),
    ],
)
@pytest.mark.parametrize("resume", [False, True])
def test_separate_target_mismatch_sends_zero_run_submissions(
    tmp_path, monkeypatch, capsys, mismatch, resume
):
    """A mismatch must hold before token exchange, durable intent or Run POST."""
    change, diagnostic = mismatch
    key, _ = ci_session(tmp_path, monkeypatch)
    argv = [
        "submit-run",
        str(tmp_path),
        "--ca",
        str(tmp_path / "ca"),
        "--ci-key",
        str(key),
    ]
    if resume:
        first_posts, _, _ = recorded_api("resume", monkeypatch)
        assert run([*argv, "--drop-ack"]) == 1
        assert len(first_posts) == 1
    posts, runs, _ = recorded_api(change, monkeypatch)
    assert run(argv) == 1
    assert diagnostic in capsys.readouterr().err
    assert posts == [] and runs == {}
    assert (tmp_path / "ci-run/intent.json").exists() == resume
    assert not (tmp_path / "ci-run/accepted.json").exists()
