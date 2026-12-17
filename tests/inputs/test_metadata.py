"""Verify stage metadata through public commands."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import shutil
import ssl
import subprocess
from threading import Thread

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from acquisition_wire import certificate

from activation.stage import (
    SERVER,
    ACCEPT,
    CANARY,
    CLUSTER,
    Destination,
    kubeconfig,
    verdict,
    enroll_keys,
    install_claim,
)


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
    # Only the absent object has no scope. Both a new signing request and an
    # accepted claim require a second, matching metadata observation.
    assert (
        destination.calls == [cluster, row, cluster] + [cluster, row, row, cluster] * 2
    )
