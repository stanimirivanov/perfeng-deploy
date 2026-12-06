"""Exercise the real acquisition entry point over loopback TLS, without GHCR."""

import http.client
import io
import os
import runpy
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from test_acquisition import Graph, encoded

from handoff.registry import REGISTRY, TOKEN_URL

ROOT = Path(__file__).resolve().parents[1]


def fixture_client():
    """Only DNS routing and the fixture trust root differ from the installed CLI."""
    port = int(os.environ["FIXTURE_PORT"])

    class Connection(http.client.HTTPSConnection):
        def __init__(self, host, timeout, context):
            assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
            context.load_verify_locations(cafile=os.environ["FIXTURE_CA"])
            super().__init__(host, timeout=timeout, context=context)
            self._create_connection = lambda addr, *args: socket.create_connection(
                ("127.0.0.1", port), *args
            )

    def deny_writes(event, args):
        if event == "open" and args[2] & (os.O_CREAT | os.O_RDWR | os.O_WRONLY):
            raise AssertionError("Reader attempted a file write")
        if event == "os.mkdir":
            raise AssertionError("Reader attempted to create a directory")

    sys.addaudithook(deny_writes)
    with patch("handoff.registry.HTTPSConnection", Connection):
        runpy.run_module("handoff", run_name="__main__")


@contextmanager
def local_registry(graph, directory):
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=offline fixture",
            "-addext",
            "subjectAltName=DNS:ghcr.io,DNS:pkg-containers.githubusercontent.com",
            "-addext",
            "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-days",
            "1",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        check=True,
        capture_output=True,
    )
    records = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            host = self.headers["Host"]
            path = urlsplit(self.path)
            auth = self.headers.get("Authorization")
            records.append((host, path.path, auth))
            data = b""
            headers = {}
            status = 200
            if host == REGISTRY and path.path == "/token":
                scope = parse_qs(path.query)["scope"][0]
                if auth != "Basic YWN0b3I6am9iLWNhbmFyeQ==":
                    status = 403
                else:
                    data = encoded({"token": scope.split(":")[1].replace("/", "-")})
            elif host == REGISTRY:
                package = path.path[4:].rsplit("/", 2)[0]
                if auth != "Bearer " + package.replace("/", "-"):
                    status = 401
                    headers["WWW-Authenticate"] = (
                        f'Bearer realm="{TOKEN_URL}",service="ghcr.io"'
                    )
                elif "/blobs/" in path.path:
                    status = 307
                    headers["Location"] = (
                        "https://pkg-containers.githubusercontent.com"
                        + path.path
                        + "?signed=canary"
                    )
                else:
                    data = graph.objects["https://ghcr.io" + path.path]
            elif (
                host == "pkg-containers.githubusercontent.com"
                and auth is None
                and path.query == "signed=canary"
            ):
                data = graph.objects["https://ghcr.io" + path.path]
            else:
                status = 403
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port, cert, records
        finally:
            server.shutdown()
            thread.join()


class ReaderCLI(unittest.TestCase):
    def test_graph_through_cli_over_tls_with_late_failure(self):
        graph = Graph()
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            with local_registry(graph, directory) as (port, cert, requests):
                env = {
                    "PATH": os.defpath,
                    "HOME": work,
                    "TMPDIR": work,
                    "GITHUB_ACTOR": "actor",
                    "GH_TOKEN": "job-canary",
                    "FIXTURE_PORT": str(port),
                    "FIXTURE_CA": str(cert),
                    "PYTHONPATH": os.pathsep.join(map(str, (ROOT, ROOT / "tests"))),
                    "HTTPS_PROXY": "http://127.0.0.1:1",
                    "SSLKEYLOGFILE": str(directory / "forbidden-tls-keys"),
                }
                command = [
                    sys.executable,
                    "-B",
                    "-c",
                    "from test_acquisition_cli import fixture_client; fixture_client()",
                    "acquire-stream",
                    "--descriptor",
                    graph.roots[0],
                    "--bundle",
                    graph.roots[1],
                ]
                good = subprocess.run(
                    command,
                    cwd=work,
                    env=env,
                    capture_output=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(good.returncode, 0, good.stderr)
                self.assertEqual(good.stderr, b"")
                with tarfile.open(fileobj=io.BytesIO(good.stdout)) as tar:
                    for digest, expected in graph.bytes.items():
                        self.assertEqual(
                            tar.extractfile("blobs/sha256/" + digest[7:]).read(),
                            expected,
                        )
                self.assertTrue(any(host.startswith("pkg-") for host, _, _ in requests))
                for host, path, auth in requests:
                    if host.startswith("pkg-"):
                        self.assertIsNone(auth)
                    elif auth and auth.startswith("Basic "):
                        self.assertEqual(path, "/token")
                # The last layer reads to EOF before a digest mismatch is knowable.
                url = max(graph.objects, key=lambda u: len(graph.objects[u]))
                graph.objects[url] = graph.objects[url][:-1] + b"!"
                bad = subprocess.run(
                    command,
                    cwd=work,
                    env=env,
                    capture_output=True,
                    timeout=20,
                    check=False,
                )
                self.assertNotEqual(bad.returncode, 0)
                self.assertGreater(len(bad.stdout), 0)
                self.assertEqual(
                    bad.stderr.strip(), b"handoff refused: object integrity mismatch"
                )
                self.assertEqual(
                    sorted(p.name for p in directory.iterdir()), ["cert.pem", "key.pem"]
                )
