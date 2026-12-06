"""Exercise the real acquisition entry point over loopback TLS, without GHCR."""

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
import pytest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from test_acquisition import Graph, encoded, REGISTRY, TOKEN_URL


ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def fixture_transport(port, cert):
    original_connect = socket.create_connection

    def connect(address, *args, **kwargs):
        return original_connect(("127.0.0.1", port), *args, **kwargs)

    original_load = ssl.SSLContext.load_default_certs

    def load_trust(context, *args):
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        original_load(context, *args)
        context.load_verify_locations(cafile=cert)

    with (
        patch("socket.create_connection", connect),
        patch.object(ssl.SSLContext, "load_default_certs", load_trust),
    ):
        yield


def fixture_client():
    def deny_writes(event, args):
        if event == "open" and args[2] & (os.O_CREAT | os.O_RDWR | os.O_WRONLY):
            raise AssertionError("Reader attempted a file write")
        if event == "os.mkdir":
            raise AssertionError("Reader attempted to create a directory")

    sys.addaudithook(deny_writes)
    with fixture_transport(int(os.environ["FIXTURE_PORT"]), os.environ["FIXTURE_CA"]):
        runpy.run_module("handoff", run_name="__main__")


@contextmanager
def local_registry(graph, directory):
    cert, key = certificate(directory)
    records = []

    Handler = registry_handler(graph, records)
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


@pytest.mark.integration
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


def certificate(directory):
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
    return cert, key


def registry_handler(graph, records):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            data, headers, status = self.reply()
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def reply(self):
            return registry_reply(self, graph, records)

    return Handler


def registry_reply(handler, graph, records):
    host = handler.headers["Host"]
    path = urlsplit(handler.path)
    auth = handler.headers.get("Authorization")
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
    return data, headers, status


def simulate_partial_pipe_writes(writer, monkeypatch):
    # A writable notification permits a partial write; the next write may block.
    import select

    real_select, real_write = select.select, os.write
    write_sizes = iter([1, 0, 7])
    pending_write = False

    def writable(read, write, exceptional, timeout=None):
        nonlocal pending_write
        if write == [writer]:
            assert not pending_write, (
                "writable pipe was polled again without a write attempt"
            )
            pending_write = True
            assert read == exceptional == []
            assert 0 < timeout <= 300
        return real_select(read, write, exceptional, timeout)

    def write_piece(fd, data):
        nonlocal pending_write
        if fd == writer:
            pending_write = False
            assert not os.get_blocking(fd)
            size = next(write_sizes, len(data))
            if size == 0:
                raise BlockingIOError
            data = data[:size]
        return real_write(fd, data)

    monkeypatch.setattr(select, "select", writable)
    monkeypatch.setattr(os, "write", write_piece)


@pytest.mark.integration
@pytest.mark.mutation
def test_acquisition_restores_pipe_and_writes_complete_trailer(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from handoff.cli import main

    graph = Graph()
    monkeypatch.setenv("GITHUB_ACTOR", "actor")
    monkeypatch.setenv("GH_TOKEN", "job-canary")
    reader, writer = os.pipe()
    simulate_partial_pipe_writes(writer, monkeypatch)
    with (
        local_registry(graph, tmp_path) as (port, cert, _),
        fixture_transport(port, cert),
        os.fdopen(reader, "rb") as source,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        received = pool.submit(source.read)
        with os.fdopen(writer, "w") as sink, patch.object(sys, "stdout", sink):
            assert (
                main(
                    [
                        "acquire-stream",
                        "--descriptor",
                        graph.roots[0],
                        "--bundle",
                        graph.roots[1],
                    ]
                )
                == 0
            )
            assert os.get_blocking(sink.fileno())
        actual = received.result(timeout=5)
        assert actual == graph.stream()


@pytest.mark.parametrize("phase", ["connect", "headers"])
def test_elapsed_budget_cancels_blocked_transport(monkeypatch, phase):
    """Stop at a deterministic blocking point and expire the caller's wait."""
    import http.client
    from concurrent.futures import Future
    from handoff import Refused
    from handoff.errors import Code
    from handoff.registry import Registry
    from test_acquisition import sha, RELEASES
    from unittest.mock import Mock

    entered, finished, release = threading.Event(), threading.Event(), threading.Event()
    methods = []

    class Connection:
        def __init__(self, *args, **kwargs):
            self.sock = Mock(spec=ssl.SSLSocket)

        def block(self):
            entered.set()
            assert release.wait(3)

        def connect(self):
            if phase == "connect":
                self.block()

        def request(self, *args, **kwargs):
            methods.append(args[0])

        def getresponse(self):
            self.block()
            raise OSError("closed")

        def close(self):
            if release.is_set():
                finished.set()

    def expire(future, timeout=None):
        assert timeout == 300.0
        assert entered.wait(3)
        raise TimeoutError

    monkeypatch.setattr(http.client, "HTTPSConnection", Connection)
    monkeypatch.setattr(Future, "result", expire)
    client = Registry("actor", "token", clock=lambda: 0.0)
    try:
        with (
            pytest.raises(Refused) as refused,
            client.fetch(RELEASES, "blobs", sha(b"x")),
        ):
            pytest.fail("response unexpectedly delivered")
        assert refused.value.code is Code.DEADLINE
    finally:
        release.set()
        assert finished.wait(3)
    assert methods == ([] if phase == "connect" else ["GET"])


@pytest.mark.integration
@pytest.mark.mutation
def test_final_socket_read_uses_remaining_budget(tmp_path, monkeypatch):
    from handoff.registry import Registry
    from test_acquisition import RELEASES

    graph = Graph()
    elapsed = 0.0
    observed = []
    set_timeout = ssl.SSLSocket.settimeout

    def record_timeout(sock, seconds):
        observed.append(seconds)
        return set_timeout(sock, seconds)

    monkeypatch.setattr(ssl.SSLSocket, "settimeout", record_timeout)
    client = Registry("actor", "job-canary", clock=lambda: elapsed)
    with (
        local_registry(graph, tmp_path) as (port, cert, _),
        fixture_transport(port, cert),
        client.fetch(RELEASES, "blobs", graph.installer["digest"]) as body,
    ):
        assert body.read(1) == b"i"
        assert observed[-1] == 20
        elapsed = 299.5
        assert body.read(1) == b"n"
        assert observed[-1] == pytest.approx(0.5)


@pytest.mark.integration
@pytest.mark.mutation
def test_pipe_timeout_refuses_handoff_and_restores_blocking_mode(
    tmp_path, monkeypatch, capfd
):
    import select
    from handoff.cli import main
    from handoff.errors import Code

    graph = Graph()
    monkeypatch.setenv("GITHUB_ACTOR", "actor")
    monkeypatch.setenv("GH_TOKEN", "job-canary")
    reader, writer = os.pipe()
    real_select, real_write = select.select, os.write

    def forbid_expired_write(fd, data):
        assert fd != writer, "acquisition wrote after the pipe deadline"
        return real_write(fd, data)

    def expire(read, write, exceptional, timeout=None):
        if write == [writer]:
            assert 0 < timeout <= 300
            assert not os.get_blocking(writer)
            return [], [], []
        return real_select(read, write, exceptional, timeout)

    monkeypatch.setattr(select, "select", expire)
    monkeypatch.setattr(os, "write", forbid_expired_write)
    with os.fdopen(reader, "rb") as source:
        with (
            os.fdopen(writer, "w") as sink,
            patch.object(sys, "stdout", sink),
            local_registry(graph, tmp_path) as (port, cert, _),
            fixture_transport(port, cert),
        ):
            status = main(
                [
                    "--debug",
                    "acquire-stream",
                    "--descriptor",
                    graph.roots[0],
                    "--bundle",
                    graph.roots[1],
                ]
            )
            assert status == 1
            assert os.get_blocking(writer)
        assert source.read() == b""
    diagnostic = capfd.readouterr().err.splitlines()
    assert diagnostic[0] == "handoff refused: acquisition deadline exceeded"
    assert Code.DEADLINE in diagnostic[1]
