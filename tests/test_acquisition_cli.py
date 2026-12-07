"""Exercise the acquisition command over loopback TLS without GHCR."""

import io
import os
import ssl
import sys
import tarfile
import threading
import time
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
from acquisition_wire import (
    BASIC,
    DELIVERY,
    WireStall,
    bearer,
    certificate,
    command_args,
    fixture_transport,
    local_registry,
    registry_factory,
    run_reader,
    signed,
)
from test_acquisition import ARGO, Graph, RELEASES, REGISTRY, with_cosign_referrer


@pytest.fixture(params=["stdlib", "httpx"])
def transport(request):
    return request.param


@pytest.fixture(scope="session")
def tls_credentials(tmp_path_factory):
    return certificate(tmp_path_factory.mktemp("acquisition-tls"))


@pytest.mark.integration
def test_original_cosign_graph_and_scoped_credentials_over_tls(
    tmp_path, tls_credentials, transport
):
    graph = with_cosign_referrer(Graph())
    with local_registry(graph, tls_credentials) as (
        port,
        cert,
        requests,
    ):
        good = run_reader(graph, tmp_path, (port, cert), transport)
    assert good.returncode == 0, good.stderr
    assert good.stderr == b""
    assert good.stdout.endswith(bytes(1024))
    with tarfile.open(fileobj=io.BytesIO(good.stdout)) as tar:
        names = {
            "blobs/sha256/" + digest[7:]: data for digest, data in graph.bytes.items()
        }
        assert sorted(tar.getnames()) == sorted(names)
        for name, expected in names.items():
            assert tar.getmember(name).isfile()
            assert tar.extractfile(name).read() == expected

    exchanges = [
        request for request in requests if urlsplit(request.target).path == "/token"
    ]
    assert [parse_qs(urlsplit(request.target).query) for request in exchanges] == [
        {"service": [REGISTRY], "scope": [f"repository:{package}:pull"]}
        for package in (RELEASES, ARGO)
    ]
    assert all(
        request.host == REGISTRY and request.auth == BASIC for request in exchanges
    )
    pulls = [
        request
        for request in requests
        if request.host == REGISTRY and request not in exchanges
    ]
    for package in (RELEASES, ARGO):
        matching = [
            request.auth
            for request in pulls
            if request.target.startswith(f"/v2/{package}/")
        ]
        assert matching[0] is None
        assert matching[1:] == [bearer(package)] * (len(matching) - 1)
    delivered = [request for request in requests if request.host != REGISTRY]
    assert [request.target for request in delivered] == [
        signed(request.target) for request in pulls if "/blobs/" in request.target
    ]
    assert delivered and all(
        request.host == DELIVERY and request.auth is None for request in delivered
    )
    assert not any(request.cookie for request in requests)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["netrc"]


class UnexpectedAcceptance(AssertionError):
    """A disallowed response produced a completed acquisition."""


def require_refusal(result, error):
    if result.returncode == 0:
        raise UnexpectedAcceptance("acquire-stream accepted a disallowed response")
    assert result.returncode == 1, result.stderr
    assert result.stderr == f"handoff refused: {error}\n".encode()
    assert not result.stdout.endswith(bytes(1024))


@pytest.mark.integration
@pytest.mark.parametrize(
    "scenario, error",
    [
        ("token-encoding", "encoded response refused"),
        ("blob-encoding", "encoded response refused"),
        ("duplicate-challenge", "ambiguous response header"),
        ("token-realm", "registry challenge refused"),
        ("redirect-host", "blob delivery refused"),
        ("redirect-chain", "registry read refused"),
        ("reference-host", "package refused"),
    ],
)
def test_transport_policy_over_tls(
    tmp_path, tls_credentials, transport, scenario, error
):
    graph = Graph()
    if scenario == "reference-host":
        graph.roots = (
            graph.roots[0].replace(REGISTRY, f"{REGISTRY}.invalid"),
            graph.roots[1],
        )
    with local_registry(graph, tls_credentials, change=policy_change(scenario)) as (
        port,
        cert,
        requests,
    ):
        result = run_reader(graph, tmp_path, (port, cert), transport)
    require_refusal(result, error)
    assert all(request.host in {REGISTRY, DELIVERY} for request in requests)
    if scenario in {
        "duplicate-challenge",
        "redirect-host",
        "redirect-chain",
        "token-realm",
    }:
        assert (
            len(requests)
            == {
                "duplicate-challenge": 1,
                "redirect-host": 5,
                "redirect-chain": 6,
                "token-realm": 1,
            }[scenario]
        )


def policy_change(scenario):
    def change(request, reply):
        if scenario == "token-encoding" and request.target.startswith("/token?"):
            reply.headers.append(("Content-Encoding", "gzip"))
        if scenario == "blob-encoding" and request.host == DELIVERY:
            reply.headers.append(("Content-Encoding", "gzip"))
        if scenario == "duplicate-challenge" and reply.status == 401:
            reply.headers.append(
                ("www-authenticate", 'Bearer realm="https://denied.invalid/"')
            )
        if scenario == "token-realm" and reply.status == 401:
            reply.headers = [
                (
                    "WWW-Authenticate",
                    f'Bearer realm="https://{REGISTRY}.invalid/token",service="{REGISTRY}"',
                )
            ]
        if scenario == "redirect-host" and reply.status == 307:
            reply.headers = [("Location", f"https://{DELIVERY}.invalid/object")]
        if scenario == "redirect-chain" and request.host == DELIVERY:
            reply.status = 307
            reply.headers = [("Location", f"https://{DELIVERY}/second")]

    return change


@pytest.mark.integration
@pytest.mark.parametrize("endpoint", ["token", "manifest", "delivery"])
@pytest.mark.parametrize(
    "transport, case",
    [
        pytest.param(
            "stdlib",
            ("duplicate-length", "ambiguous response header"),
            id="stdlib-duplicate-length",
        ),
        pytest.param(
            "httpx",
            ("duplicate-length", "ambiguous response header"),
            id="httpx-duplicate-length",
            marks=pytest.mark.xfail(
                raises=UnexpectedAcceptance,
                strict=True,
                reason="HTTPX coalesces equal Content-Length fields",
            ),
        ),
        pytest.param(
            "stdlib",
            ("duplicate-transfer", "ambiguous response header"),
            id="stdlib-duplicate-transfer",
        ),
        pytest.param(
            "httpx",
            ("duplicate-transfer", "invalid source, path or transport failure"),
            id="httpx-duplicate-transfer",
        ),
        pytest.param("stdlib", ("mixed", "invalid response length"), id="stdlib-mixed"),
        pytest.param("httpx", ("mixed", "invalid response length"), id="httpx-mixed"),
    ],
)
def test_successful_response_requires_unambiguous_framing(
    tmp_path, tls_credentials, transport, endpoint, case
):
    framing, error = case

    def frame_response(request, reply):
        matches = {
            "token": request.target.startswith("/token?"),
            "manifest": "/manifests/" in request.target,
            "delivery": request.host == DELIVERY,
        }
        if reply.status != 200 or not matches[endpoint]:
            return
        if framing == "duplicate-length":
            reply.headers.append(("content-length", str(len(reply.data))))
            return
        reply.headers.append(("Transfer-Encoding", "chunked"))
        if framing == "duplicate-transfer":
            reply.headers.append(("transfer-encoding", "chunked"))
            reply.send_length = False
        reply.data = f"{len(reply.data):x}\r\n".encode() + reply.data + b"\r\n0\r\n\r\n"

    graph = Graph()
    with local_registry(graph, tls_credentials, change=frame_response) as (
        port,
        cert,
        _,
    ):
        result = run_reader(graph, tmp_path, (port, cert), transport)
    require_refusal(result, error)


@pytest.mark.integration
@pytest.mark.parametrize(
    "scenario, error",
    [
        ("short", "object size mismatch"),
        ("conflicting-duplicate", "conflicting descriptor"),
        ("late", "object integrity mismatch"),
    ],
)
def test_failed_graph_cannot_be_accepted(
    tmp_path, tls_credentials, transport, scenario, error
):
    graph = (
        Graph(layer_sizes=(180224, 180225))
        if scenario == "conflicting-duplicate"
        else Graph()
    )
    url = max(graph.objects, key=lambda u: len(graph.objects[u]))
    assert len(graph.objects[url]) == 180224
    if scenario == "short":
        graph.objects[url] = graph.objects[url][:-1]
    if scenario == "late":
        graph.objects[url] = graph.objects[url][:-1] + b"!"
    with local_registry(graph, tls_credentials) as (
        port,
        cert,
        _,
    ):
        result = run_reader(graph, tmp_path, (port, cert), transport)
    require_refusal(result, error)
    assert result.stdout
    if scenario == "late":
        assert b"private-payload-canary" in result.stdout
    assert sorted(path.name for path in tmp_path.iterdir()) == ["netrc"]


@pytest.mark.integration
@pytest.mark.parametrize(
    "ceilings, error, partial",
    [
        pytest.param({"metadata": 32}, "object limit exceeded", False, id="metadata"),
        pytest.param({"layer": 4096}, "object limit exceeded", True, id="layer"),
        pytest.param({"archive": 2048}, "archive limit exceeded", True, id="archive"),
        pytest.param(
            {"transfer": 4096}, "transfer limit exceeded", True, id="transfer"
        ),
        pytest.param({"objects": 1}, "object count exceeded", True, id="objects"),
    ],
)
def test_reduced_ceiling_through_acquisition_api(
    tls_credentials, transport, ceilings, error, partial
):
    from handoff import Refused
    from handoff.acquire import Limits, acquire

    graph = Graph()
    output = io.BytesIO()
    with (
        local_registry(graph, tls_credentials) as (port, cert, _),
        fixture_transport(port, cert),
        pytest.raises(Refused, match=error),
    ):
        registry = registry_factory(transport)("actor", "job-canary")
        acquire(registry, output, *graph.roots, Limits(**ceilings))
    assert bool(output.getvalue()) == partial
    assert not output.getvalue().endswith(bytes(1024))


@pytest.mark.integration
@pytest.mark.parametrize("problem", ["untrusted", "wrong-host"])
def test_required_tls_trust_and_hostname(tmp_path, tls_credentials, transport, problem):
    graph = Graph()
    credentials = tls_credentials
    if problem == "wrong-host":
        credentials = certificate(tmp_path, "DNS:unapproved.invalid")
    with local_registry(graph, credentials) as (
        port,
        cert,
        requests,
    ):
        result = run_reader(
            graph,
            tmp_path,
            (port, cert if problem == "wrong-host" else None),
            transport,
        )
    require_refusal(result, "invalid source, path or transport failure")
    assert result.stdout == b""
    assert requests == []


@pytest.mark.integration
def test_openssl_default_trust_can_load_a_ca_from_environment(
    tmp_path, tls_credentials, transport
):
    graph = Graph()
    with local_registry(graph, tls_credentials) as (port, cert, _):
        result = run_reader(
            graph,
            tmp_path,
            (port, None),
            transport,
            extra_env={"SSL_CERT_FILE": str(cert)},
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.endswith(bytes(1024))


class PeerConnectionLeftOpen(AssertionError):
    """The TLS peer did not observe cleanup after the reader canceled."""


@pytest.mark.integration
@pytest.mark.parametrize(
    "transport, phase",
    [
        ("stdlib", "tls"),
        pytest.param(
            "httpx",
            "tls",
            marks=pytest.mark.xfail(
                raises=PeerConnectionLeftOpen,
                strict=True,
                reason="HTTPX leaves the socket open on TLS handshake cancellation",
            ),
        ),
        *(
            (backend, phase)
            for backend in ("stdlib", "httpx")
            for phase in ("headers", "body", "trailers", "pipe")
        ),
    ],
)
def test_one_elapsed_deadline_over_tls_and_pipe(
    tls_credentials, transport, phase, capfd
):
    from handoff.cli import main
    from handoff.errors import Code

    graph = Graph()
    stall = WireStall(phase)
    read_fd, write_fd = os.pipe()
    filled = fill_pipe(write_fd) if phase == "pipe" else b""
    with (
        local_registry(graph, tls_credentials, stall=stall) as (port, cert, requests),
        fixture_transport(port, cert),
        patch.dict(os.environ, {"GITHUB_ACTOR": "actor", "GH_TOKEN": "job-canary"}),
        os.fdopen(read_fd, "rb") as source,
    ):
        with os.fdopen(write_fd, "w") as sink, patch.object(sys, "stdout", sink):
            start = time.monotonic()
            status = main(
                command_args(graph, debug=True),
                registry_factory=registry_factory(transport, budget=stall.budget),
            )
            elapsed = time.monotonic() - start
            assert os.get_blocking(sink.fileno())
        actual = source.read()
        diagnostic = capfd.readouterr().err.splitlines()
        assert (
            status == 1
            and diagnostic[0] == "handoff refused: acquisition deadline exceeded"
        ), diagnostic
        assert Code.DEADLINE in diagnostic[1]
        assert stall.budget - 0.15 <= elapsed < stall.budget + 0.45, elapsed
        if phase == "pipe":
            # The pipe had no reader until the command returned.
            assert actual == filled
            assert len(requests) == 3 and "/manifests/" in requests[-1].target
        else:
            assert not actual
            assert stall.entered.is_set()
            if not stall.peer_closed.wait(0.8):
                raise PeerConnectionLeftOpen(phase)


def fill_pipe(fd):
    block = b"!" * os.fpathconf(fd, "PC_PIPE_BUF")
    filled = 0
    os.set_blocking(fd, False)
    try:
        while True:
            filled += os.write(fd, block)
    except BlockingIOError:
        return b"!" * filled
    finally:
        os.set_blocking(fd, True)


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
        local_registry(graph, certificate(tmp_path)) as (port, cert, _),
        fixture_transport(port, cert),
        os.fdopen(reader, "rb") as source,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        received = pool.submit(source.read)
        with os.fdopen(writer, "w") as sink, patch.object(sys, "stdout", sink):
            assert main(command_args(graph)) == 0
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
        local_registry(graph, certificate(tmp_path)) as (port, cert, _),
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
            local_registry(graph, certificate(tmp_path)) as (port, cert, _),
            fixture_transport(port, cert),
        ):
            status = main(command_args(graph, debug=True))
            assert status == 1
            assert os.get_blocking(writer)
        assert source.read() == b""
    diagnostic = capfd.readouterr().err.splitlines()
    assert diagnostic[0] == "handoff refused: acquisition deadline exceeded"
    assert Code.DEADLINE in diagnostic[1]
