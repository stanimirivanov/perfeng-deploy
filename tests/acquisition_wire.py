"""Loopback TLS fixtures with real hostname checks for the acquisition reader."""

import hashlib
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from pathlib import Path
from typing import NamedTuple
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

# Independent fixture contract, so a change in the installed reader cannot
# silently change both the expected wire format and the synthetic publisher.
REGISTRY = "ghcr.io"
TOKEN_URL = "https://ghcr.io/token"
RELEASES = "stanimirivanov/registry-qualification-a-retained/releases"
ARGO = "stanimirivanov/registry-qualification-a-retained/argo"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
EMPTY = "application/vnd.oci.empty.v1+json"
CONFIG = "application/vnd.perfeng.release.config.v2+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def ref(package, digest):
    return f"{REGISTRY}/{package}@{digest}"


def encoded(value):
    return json.dumps(value, indent=2).encode() + b"\n"


class Response(io.BytesIO):
    def __init__(self, status, data=b"", headers=()):
        super().__init__(data)
        self.status = status
        self.headers = Message()
        for key, value in headers:
            self.headers[key] = value


DELIVERY = "pkg-containers.githubusercontent.com"

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def fixture_transport(port, cert):
    original_resolve = socket.getaddrinfo
    original_connect = socket.socket.connect

    def resolve(host, service, *args, **kwargs):
        name = host.decode("ascii") if isinstance(host, bytes) else host
        assert name in (REGISTRY, DELIVERY) and service == 443, (host, service)
        return original_resolve("127.0.0.1", service, *args, **kwargs)

    def connect(sock, address):
        assert address == ("127.0.0.1", 443), address
        return original_connect(sock, ("127.0.0.1", port))

    original_load = ssl.SSLContext.load_default_certs

    def load_trust(context, *args):
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        original_load(context, *args)
        if cert:
            context.load_verify_locations(cafile=cert)

    with (
        patch("socket.getaddrinfo", resolve),
        patch.object(socket.socket, "connect", connect),
        patch.object(ssl.SSLContext, "load_default_certs", load_trust),
    ):
        yield


def fixture_client():
    from handoff.cli import main

    def deny_writes(event, args):
        if event == "open" and args[2] & (os.O_CREAT | os.O_RDWR | os.O_WRONLY):
            raise AssertionError("Reader attempted a file write")
        if event == "os.mkdir":
            raise AssertionError("Reader attempted to create a directory")

    sys.addaudithook(deny_writes)
    with fixture_transport(
        int(os.environ["FIXTURE_PORT"]), os.environ.get("FIXTURE_CA")
    ):
        sys.exit(main(sys.argv[1:]))


@contextmanager
def local_registry(graph, cert, *, change=None, stall=None, methods=None):
    records = []
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert)

    class Server(ThreadingHTTPServer):
        def process_request_thread(self, request, address):
            with request:
                request.settimeout(4)
                if stall and stall.hold_handshake(request):
                    return
                try:
                    with tls.wrap_socket(request, server_side=True) as secure:
                        super().process_request_thread(secure, address)
                except OSError:
                    # Trust and hostname tests abort the handshake.
                    pass

    with Server(
        ("127.0.0.1", 0), registry_handler(graph, records, change, stall, methods)
    ) as server:
        thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.05), daemon=True
        )
        thread.start()
        try:
            yield server.server_port, cert, records
        finally:
            server.shutdown()
            thread.join()


def run_reader(graph, directory, endpoint, *, extra_env=None):
    port, cert = endpoint
    work = str(directory)
    netrc = directory / "netrc"
    netrc.write_text(
        f"machine {REGISTRY} login ambient password netrc-secret\nmachine {DELIVERY} login ambient password delivery-secret\n"
    )
    netrc.chmod(0o600)
    env = {
        "PATH": os.defpath,
        "HOME": work,
        "TMPDIR": work,
        "GITHUB_ACTOR": "actor",
        "GH_TOKEN": "job-canary",
        "FIXTURE_PORT": str(port),
        "PYTHONPATH": os.pathsep.join(map(str, (ROOT, ROOT / "tests"))),
        "HTTP_PROXY": "http://proxy.invalid:9",
        "HTTPS_PROXY": "http://proxy.invalid:9",
        "ALL_PROXY": "http://proxy.invalid:9",
        "NETRC": str(directory / "netrc"),
        "SSL_CERT_FILE": str(directory / "no-default-ca.pem"),
        "SSL_CERT_DIR": str(directory / "no-default-ca-dir"),
        "SSLKEYLOGFILE": str(directory / "forbidden-tls-keys"),
    }
    if cert is not None:
        env["FIXTURE_CA"] = str(cert)
    if extra_env:
        env.update(extra_env)
    command = [
        sys.executable,
        "-B",
        "-c",
        "from acquisition_wire import fixture_client; fixture_client()",
        *command_args(graph),
    ]
    return subprocess.run(
        command, cwd=work, env=env, capture_output=True, timeout=20, check=False
    )


def certificate(directory, names=f"DNS:{REGISTRY},DNS:{DELIVERY}"):
    pem = directory / "tls.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-noenc",
            "-subj",
            "/CN=offline fixture",
            "-addext",
            f"subjectAltName={names}",
            "-days",
            "1",
            "-keyout",
            pem,
            "-out",
            pem,
        ],
        check=True,
        capture_output=True,
    )
    return pem


BASIC = "Basic YWN0b3I6am9iLWNhbmFyeQ=="

SIGNED_PREFIX = "/signed/../"

SIGNED_QUERY = "signed=%2fCanary&signed=a+b&empty="


class Request(NamedTuple):
    host: str
    target: str
    auth: str | None
    cookie: str | None


@dataclass
class Reply:
    data: bytes = b""
    status: int = 200
    headers: list[tuple[str, str]] = field(default_factory=list)
    send_length: bool = True


def signed(path):
    return SIGNED_PREFIX + path[1:] + "?" + SIGNED_QUERY


def bearer(package):
    return "Bearer " + package.replace("/", "-")


def registry_handler(graph, records, change, stall, methods=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def parse_request(self):
            parsed = super().parse_request()
            if methods is not None:
                methods.append(self.command if parsed else "invalid")
            return parsed

        def do_GET(self):
            request = Request(
                self.headers["Host"],
                self.path,
                self.headers.get("Authorization"),
                self.headers.get("Cookie"),
            )
            records.append(request)
            reply = registry_reply(request, graph)
            if change:
                change(request, reply)
            if stall and stall.send(self.wfile, len(records), reply):
                return
            self.send_response(reply.status)
            for name, value in reply.headers:
                self.send_header(name, value)
            if reply.send_length:
                self.send_header("Content-Length", str(len(reply.data)))
            self.end_headers()
            if reply.data:
                self.wfile.write(reply.data)

    return Handler


def registry_reply(request, graph):
    target = urlsplit(request.target)
    if request.host == REGISTRY and target.path == "/token":
        scope = parse_qs(target.query).get("scope", [])
        if request.auth == BASIC and scope in [
            [f"repository:{package}:pull"] for package in (RELEASES, ARGO)
        ]:
            return Reply(encoded({"token": bearer(scope[0].split(":")[1])[7:]}))
    elif request.host == REGISTRY:
        package = target.path[4:].rsplit("/", 2)[0]
        if request.auth != bearer(package):
            challenge = f'Bearer realm="{TOKEN_URL}",service="{REGISTRY}",scope="repository:{package}:pull"'
            return Reply(
                status=401,
                headers=[
                    ("WWW-Authenticate", challenge),
                    ("Set-Cookie", "canary=registry; Secure; Path=/"),
                ],
            )
        url = f"https://{REGISTRY}" + target.path
        if url not in graph.objects:
            return Reply(status=404)
        if "/blobs/" in target.path:
            return Reply(
                status=307,
                headers=[("Location", f"https://{DELIVERY}" + signed(target.path))],
            )
        return Reply(graph.objects[url])
    elif (
        request.host == DELIVERY
        and target.query == SIGNED_QUERY
        and target.path.startswith(SIGNED_PREFIX)
    ):
        return Reply(
            graph.objects[
                f"https://{REGISTRY}/" + target.path.removeprefix(SIGNED_PREFIX)
            ]
        )
    return Reply(status=403)


class WireStall:
    """Spend part of the one budget before holding a later wire operation open."""

    budget = 1.4
    initial_delay = 0.6

    def __init__(self, phase):
        self.phase = phase
        self.connections = count(1)
        self.entered = threading.Event()
        self.peer_closed = threading.Event()

    def hold_handshake(self, sock):
        if next(self.connections) != 2 or self.phase != "tls":
            return False
        try:
            # Read the kernel-delivered ClientHello, then leave TLS unfinished.
            if sock.recv(16384):
                self.entered.set()
                while sock.recv(16384):
                    pass
                self.peer_closed.set()
        except ConnectionResetError:
            self.peer_closed.set()
        return True

    def send(self, sink, request_number, reply):
        if request_number == 1:
            time.sleep(self.initial_delay)
        if request_number != 3 or self.phase in ("tls", "pipe"):
            return False
        self.entered.set()
        try:
            self.drip(sink, reply.data)
        except OSError:
            self.peer_closed.set()
        return True

    def drip(self, sink, data):
        status = b"HTTP/1.1 200 OK\r\n"
        if self.phase == "headers":
            sink.write(status + b"X-Wait: ")
            drip = b"." * 80
        elif self.phase == "body":
            sink.write(status + f"Content-Length: {len(data)}\r\n\r\n".encode())
            drip = data
        else:
            sink.write(status + b"Transfer-Encoding: chunked\r\n\r\n")
            sink.write(f"{len(data):x}\r\n".encode() + data + b"\r\n0\r\nX-Wait: ")
            drip = b"." * 80
        for byte in drip:
            sink.write(bytes([byte]))
            time.sleep(0.08)


def command_args(graph, *, debug=False):
    args = ["--debug"] if debug else []
    return [
        *args,
        "acquire-stream",
        "--descriptor",
        graph.roots[0],
        "--bundle",
        graph.roots[1],
    ]
