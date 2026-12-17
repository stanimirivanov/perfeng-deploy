"""Exercise the CLI against a verified multi-stage release and recording destination."""

from contextlib import contextmanager
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import shutil
import ssl
import subprocess
from threading import Thread

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from acquisition_wire import certificate
from handoff.cli import main

from activation.stage import (
    SERVER as SERVER,
    CA as CA,
    OPTIONAL as OPTIONAL,
    GATE as GATE,
    FUTURE as FUTURE,
    LATER as LATER,
    REQUIRED as REQUIRED,
    ROLES as ROLES,
    ACCEPT as ACCEPT,
    CANARY as CANARY,
    CLUSTER as CLUSTER,
    input_row as input_row,
    consumer as consumer,
    staged_release as staged_release,
    checkout as checkout,
    Destination as Destination,
    recording_processes as recording_processes,
    RecordingProxy as RecordingProxy,
    kubeconfig as kubeconfig,
    verdict as verdict,
    scope_uri as scope_uri,
    enroll_keys as enroll_keys,
    install_claim as install_claim,
)


@pytest.fixture
def lab(tmp_path, monkeypatch, checkout):
    destination = Destination()
    recording_processes(monkeypatch, destination)
    registration = kubeconfig(
        tmp_path,
        {"server": "https://unused.invalid", "certificate-authority-data": "test-ca"},
    )
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    return destination, [
        "verify-stage",
        *checkout,
        "--registration",
        registration,
        "--evidence",
        str(evidence),
    ]


@pytest.fixture
def enrolled(lab, tmp_path, capsys):
    destination, command = lab
    rows = verdict(command, capsys, status=1)
    keys = [ec.generate_private_key(ec.SECP256R1()) for _ in REQUIRED]
    owners = list(zip((rows[name] for name in REQUIRED), keys, strict=True))
    enroll_keys(tmp_path, owners)
    claims = {
        name: install_claim(tmp_path, row, key)
        for name, (row, key) in zip(REQUIRED, owners, strict=True)
    }
    return destination, command, rows, keys, claims


def test_each_due_row_requires_current_owner_evidence(enrolled, capsys):
    destination, command, _, _, claims = enrolled
    rows = verdict(command, capsys)
    assert {name: row["status"] for name, row in rows.items()} == {
        SERVER: "verified",
        CA: "verified",
        GATE: "verified",
        OPTIONAL: "optional-absent",
        FUTURE: "future",
        LATER: "optional-absent",
    }
    assert rows[SERVER]["requirement"]["deadline"] == "foundations"
    assert rows[SERVER]["requirement"]["keys"] == ["s3.json"]
    assert rows[GATE]["requirement"]["producer"]["name"] == "issuer"
    for name, token in claims.items():
        raw = token.read_bytes()
        token.unlink()
        assert verdict(command, capsys, status=1)[name]["status"] == "blocked"
        token.write_bytes(b"invalid")
        assert "invalid" in verdict(command, capsys, status=1)[name]["remediation"]
        token.write_bytes(raw)
    assert all(call[0] == "GET" for call in destination.calls)
    assert not any(path.endswith("/" + FUTURE) for _, path, _ in destination.calls)


def test_new_01_corrects_omitted_server_input_without_writes(
    enrolled, capsys, tmp_path
):
    destination, command, rows, keys, _ = enrolled
    server = destination.objects.pop(SERVER)
    blocked = verdict(command, capsys, "foundations", status=1)
    assert blocked[SERVER]["requirement"]["consumers"][0]["name"] == "seaweedfs"
    assert blocked[SERVER]["status"] == "blocked"
    assert "required object absent" in blocked[SERVER]["remediation"]
    destination.objects[SERVER] = server
    assert (
        "scope differs"
        in verdict(command, capsys, "foundations", status=1)[SERVER]["remediation"]
    )
    install_claim(tmp_path, rows[SERVER], keys[0], scope={"stage": "foundations"})
    assert verdict(command, capsys, "foundations")[SERVER]["status"] == "verified"
    assert {method for method, _, _ in destination.calls} == {"GET"}


@pytest.mark.parametrize(
    "changes",
    [
        {"targetUid": CANARY},
        {"descriptor": CANARY},
        {"stage": "foundations"},
        {"object": {"uid": "foreign", "resourceVersion": "9"}},
        {"object": {"uid": "server-uid", "resourceVersion": "2"}},
        {"consumers": []},
    ],
)
def test_substituted_evidence_scope_refuses(enrolled, capsys, tmp_path, changes):
    _, command, rows, keys, _ = enrolled
    install_claim(tmp_path, rows[SERVER], keys[0], scope=changes)
    assert "scope differs" in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_standard_claim_validity_replaces_the_fixed_age_limit(
    enrolled, capsys, tmp_path
):
    _, command, rows, keys, _ = enrolled
    now = int(datetime.now(UTC).timestamp())
    row, key = rows[SERVER], keys[0]
    assert row["evidenceJWT"]["sub"] == scope_uri(row["evidenceScope"])
    install_claim(tmp_path, row, key, claims={"iat": now - 7200, "exp": now + 120})
    assert verdict(command, capsys)[SERVER]["status"] == "verified"
    for claims, reason in [
        ({"iat": now - 7200, "exp": now}, "expired"),
        ({"iat": now + 300}, "yet valid"),
        ({"nbf": now + 300}, "yet valid"),
        ({"exp": CANARY}, "invalid"),
        ({"exp": float(now + 600)}, "invalid"),
        ({"aud": CANARY}, "audience"),
        ({"iss": CANARY}, "issuer"),
    ]:
        install_claim(tmp_path, row, key, claims=claims)
        assert reason in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_owner_of_a_different_row_cannot_sign(enrolled, capsys, tmp_path):
    _, command, rows, keys, _ = enrolled
    install_claim(tmp_path, rows[CA], keys[0])
    assert "unauthorized" in verdict(command, capsys, status=1)[CA]["remediation"]
    (tmp_path / "stage-owner-jwks.json").unlink()
    assert (
        "enroll the owner" in verdict(command, capsys, status=1)[SERVER]["remediation"]
    )


def test_token_type_and_algorithm_are_fixed(enrolled, capsys):
    _, command, rows, keys, tokens = enrolled
    path = tokens[SERVER]
    claims = jwt.decode(
        path.read_bytes().strip(),
        keys[0].public_key(),
        algorithms=["ES256"],
        audience=rows[SERVER]["evidenceJWT"]["aud"],
    )
    path.write_text(
        jwt.encode(claims, keys[0], algorithm="ES256", headers={"typ": "JWT"})
    )
    assert "token type" in verdict(command, capsys, status=1)[SERVER]["remediation"]
    path.write_text(jwt.encode(claims, None, algorithm="none"))
    assert "invalid" in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_owner_key_is_rechecked_after_observations(enrolled, capsys, tmp_path):
    destination, command, _, _, _ = enrolled

    def withdraw(name):
        if name == GATE:
            (tmp_path / "stage-owner-jwks.json").write_text('{"keys": []}')

    destination.after_read = withdraw
    assert main([*command, "--stage", "preparation"]) == 1
    capture = capsys.readouterr()
    assert "owner enrollment changed" in capture.err and not capture.out


@pytest.mark.parametrize("replace_uid", [False, True])
def test_previous_version_token_cannot_be_replayed(enrolled, capsys, replace_uid):
    destination, command, _, _, _ = enrolled
    assert verdict(command, capsys)[SERVER]["status"] == "verified"
    if replace_uid:
        destination.objects[SERVER] = ("secrets", "replacement-uid")
    else:
        destination.versions[SERVER] = "10"
    assert "scope differs" in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_changes_during_verification_invalidate_the_verdict(enrolled, capsys):
    destination, command, _, _, _ = enrolled

    def advance(name):
        if name == GATE:
            destination.versions[SERVER] = "10"

    destination.after_read = advance
    assert (
        "version changed" in verdict(command, capsys, status=1)[SERVER]["remediation"]
    )


def test_root_reads_no_namespace_dependent_rows_and_unknown_or_foreign_targets_refuse(
    lab, capsys
):
    destination, command = lab
    rows = verdict(command, capsys, "root")
    assert set(row["status"] for row in rows.values()) == {"future"}
    assert [path for _, path, _ in destination.calls] == [CLUSTER, CLUSTER]
    assert main([*command, "--stage", CANARY]) == 1
    assert capsys.readouterr().err.endswith(
        "select a stage from the approved release\n"
    )
    destination.cluster_uid = "other-cluster"
    assert main([*command, "--stage", "preparation"]) == 1
    capture = capsys.readouterr()
    assert "differs from registered UID" in capture.err and not capture.out


def test_future_required_consumer_becomes_due(enrolled, capsys):
    _, command, _, _, _ = enrolled
    rows = verdict(command, capsys, "run", status=1)
    for name in (LATER, FUTURE):
        assert "required object absent" in rows[name]["remediation"]


@pytest.mark.parametrize(
    ("status", "reply", "message"),
    [
        (200, {"kind": "Secret", "data": {"s3.json": CANARY}}, "metadata-only"),
        (406, {}, "metadata read refused"),
        (404, {"kind": "Status", "reason": "NotFound"}, "metadata read refused"),
        (
            200,
            {
                "apiVersion": "meta.k8s.io/v1",
                "kind": "PartialObjectMetadata",
                "metadata": {"name": SERVER, "namespace": "wrong"},
            },
            "identity changed",
        ),
        (
            200,
            {
                "apiVersion": "meta.k8s.io/v1",
                "kind": "PartialObjectMetadata",
                "metadata": {"name": SERVER, "namespace": "perf-platform"},
            },
            "lacks a current UID",
        ),
    ],
)
def test_observation_failures_have_value_free_refusals(
    lab, capsys, status, reply, message
):
    destination, command = lab
    destination.failures[SERVER] = (status, reply)
    assert message in verdict(command, capsys, status=1)[SERVER]["remediation"]


@contextmanager
def recording_https_api(directory, destination):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, result = destination.response(
                "GET", self.path, self.headers["Accept"]
            )
            body = json.dumps(result).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def refuse_mutation(self):
            destination.calls.append((self.command, self.path, None))
            self.send_error(405)

        do_POST = do_PUT = do_PATCH = do_DELETE = refuse_mutation

        def log_message(self, *_):
            pass

    pem = certificate(directory, names="IP:127.0.0.1")
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(pem)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield {
                "server": f"https://127.0.0.1:{server.server_port}",
                "certificate-authority": str(pem),
            }
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.integration
def test_smallstep_issuer_matches_operator_procedure(enrolled, capsys, tmp_path):
    step = os.environ.get("PERFENG_TEST_STEP")
    if not step:
        pytest.skip("set PERFENG_TEST_STEP to the Smallstep executable")
    _, command, rows, keys, tokens = enrolled
    key_path = tmp_path / "synthetic-owner.jwk"
    key_path.write_text(jwt.algorithms.ECAlgorithm.to_jwk(keys[0]))
    claims = rows[SERVER]["evidenceJWT"]
    now = int(datetime.now(UTC).timestamp())
    with tokens[SERVER].open("wb") as out:
        subprocess.run(
            [
                step,
                "crypto",
                "jwt",
                "sign",
                "--alg",
                "ES256",
                "--key",
                str(key_path),
                "--header",
                "typ=perfeng-stage-evidence+jwt",
                "--iss",
                claims["iss"],
                "--aud",
                claims["aud"],
                "--sub",
                claims["sub"],
                "--iat",
                str(now),
                "--exp",
                str(now + 600),
            ],
            stdin=subprocess.DEVNULL,
            stdout=out,
            check=True,
        )
    assert verdict(command, capsys)[SERVER]["status"] == "verified"


@pytest.mark.integration
def test_metadata_transport_uses_only_named_gets(
    tmp_path, checkout, monkeypatch, capsys
):
    if not shutil.which("kubectl"):
        pytest.skip("pinned kubectl required")
    # Keep the actual kubectl proxy and curl processes. Stub synthetic Cosign only.
    original = subprocess.run

    def run(argv, **kwargs):
        if argv[0] == os.environ.get("PERFENG_TEST_COSIGN"):
            return subprocess.CompletedProcess(argv, 0)
        return original(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    destination = Destination()
    server = destination.objects.pop(SERVER)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    with recording_https_api(tmp_path, destination) as cluster:
        registration = kubeconfig(tmp_path, cluster)
        command = [
            "verify-stage",
            *checkout,
            "--registration",
            registration,
            "--evidence",
            str(evidence),
        ]
        rows = verdict(command, capsys, "foundations", status=1)
        assert "required object absent" in rows[SERVER]["remediation"]
        destination.objects[SERVER] = server
        rows = verdict(command, capsys, "foundations", status=1)
        assert "owner evidence unavailable" in rows[SERVER]["remediation"]
        key = ec.generate_private_key(ec.SECP256R1())
        enroll_keys(tmp_path, [(rows[SERVER], key)])
        install_claim(tmp_path, rows[SERVER], key)
        assert verdict(command, capsys, "foundations")[SERVER]["status"] == "verified"
    row = ("GET", f"/api/v1/namespaces/perf-platform/secrets/{SERVER}", ACCEPT)
    cluster = ("GET", CLUSTER, ACCEPT)
    assert destination.calls == [cluster, row, cluster] * 2 + [
        cluster,
        row,
        row,
        cluster,
    ]
