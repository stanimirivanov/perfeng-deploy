"""Public CLI regression for the principal-scoped Run Management v1 replay."""

import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import jwt


UID = "01234567-89ab-cdef-0123-456789abcdef"
NAME = "perfeng-independent-disposable"
CONNECTION = {"server": "https://127.0.0.1:39105", "certificate-authority-data": "Y2E="}


def enroll_target(session):
    """Provide distinct session registration and Infrastructure-owned bindings."""
    observer = session / "observer.json"
    context = "kind-" + NAME
    observer.write_text(
        json.dumps(
            {
                "current-context": context,
                "clusters": [{"name": NAME, "cluster": CONNECTION}],
                "contexts": [
                    {"name": context, "context": {"cluster": NAME, "user": "reader"}}
                ],
                "users": [{"name": "reader", "user": {"token": "fixture"}}],
            }
        )
    )
    registration = {
        "schemaVersion": 1,
        "kubeconfig": str(observer),
        "context": context,
        "kubeSystemUid": UID,
    }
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
        }
    elif "whoami" in command:
        result = dict(
            status=dict(
                userInfo=dict(
                    username="other"
                    if change == "actor"
                    else "system:serviceaccount:perf-platform:stage-observer"
                )
            )
        )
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


def ci_session(tmp_path):
    """Supply approved material and a CI principal."""
    session = tmp_path
    (session / "anonymous").mkdir()
    (session / "anonymous/receipt.json").write_text(
        '{"descriptor":"release@sha256:abc"}'
    )
    (session / "workloads").mkdir()
    enroll_target(session)
    key = session / "ci.pem"
    key.write_bytes(
        rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (session / "ca").write_bytes(b"gateway")
    (session / "enrollment/first-create" / (UID + ".gateway.json")).write_text(
        json.dumps(
            dict(
                targetUid=UID,
                issuer="https://issuer.checkout-439.test:18459/realms/checkout-439",
                api="https://api.checkout-439.test:18459",
                caSha256=sha256(b"gateway").hexdigest(),
            )
        )
    )

    data = registry()
    selected = SimpleNamespace(
        members={"cm": json.dumps({"kind": "ConfigMap", "data": data}).encode()},
        index={"applications": [dict(name="app-sample-sut", revision="sha")]},
    )

    identity = {
        "iss": "https://issuer.checkout-439.test:18459/realms/checkout-439",
        "azp": "perfeng-ci",
        "sub": "ci",
    }
    return key, identity, selected


def recorded_api(monkeypatch, lab):
    """Model the principal-scoped idempotency response."""

    def transport(command, **kwargs):
        change = lab.change
        if "verify-stage" in command:
            result = lab.verify(command)
            if change in {"descriptor", "targetUid", "stage", "eligible"}:
                result.stdout = json.dumps(
                    {**json.loads(result.stdout), change: "unrelated"}
                ).encode()
            return result
        if "--unix-socket" in command:
            return lab.metadata(command)
        if "jsonpath={.clusters[0].cluster}" in command:
            return SimpleNamespace(stdout=json.dumps(CONNECTION).encode())
        if command[0] == "kubectl":
            return kubernetes(command, change)
        assert change not in ("endpoint", "uid", "ca"), "unexpected outbound CI request"
        out = Path(command[command.index("--output") + 1])
        assert Path(command[command.index("--cacert") + 1]).read_bytes() == b"gateway"
        assert Path(command[command.index("--capath") + 1]).is_dir()
        if "issuer." in command[-1]:
            assert (
                command[-1]
                == "https://issuer.checkout-439.test:18459/realms/checkout-439/protocol/openid-connect/token"
            )
            lab.exchanges += 1
            out.write_text(
                json.dumps(
                    {"access_token": jwt.encode(lab.identity, key="", algorithm="none")}
                )
            )
            return SimpleNamespace(stdout=b"200")
        return create(lab, command, kwargs["input"], out)

    monkeypatch.setattr(subprocess, "run", transport)


def registry():
    entry = dict(
        policy="policies/checkout-smoke.json",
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
    return data


def create(lab, command, raw, out):
    change = lab.change
    posts, runs, rid = lab.posts, lab.effects, lab.rid
    headers = raw.decode().splitlines()
    (key_header,) = [h for h in headers if "Idempotency-Key:" in h]
    body = Path(command[command.index("--data-binary") + 1][1:]).read_bytes()
    assert command[-1] == "https://api.checkout-439.test:18459/v1/runs"
    posts.append((key_header, body))
    saved = json.loads((lab.root / "ci-run/intent.json").read_bytes())
    assert saved["key"] in key_header and saved["binding"]["request"] == json.loads(
        body
    )
    principal = lab.identity["sub"]
    runs.setdefault((principal, key_header), rid)
    if change == "lost-response" and len(posts) == 1:
        raise subprocess.TimeoutExpired("recorded", 12)
    out.write_text(
        json.dumps(
            {
                "id": "invalid" if change == "bad-id" else runs[principal, key_header],
                "request": {} if change == "different-request" else json.loads(body),
            }
        )
    )
    return SimpleNamespace(stdout=b"201")
