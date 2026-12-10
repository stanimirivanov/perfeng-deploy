"""Exercise package-scoped token lifetimes, response boundaries and diagnostics."""

import json
import socket
import ssl
from datetime import UTC, datetime, timedelta

import pytest
from handoff import Refused
from handoff.errors import Code
from handoff.registry import Registry
from acquisition_wire import Response, TOKEN_URL, RELEASES, sha
from test_acquisition import Exchange


@pytest.mark.parametrize(
    "actor,token",
    [(None, "job"), ("", "job"), ("a:b", "job"), ("actor", None), ("actor", "")],
)
def test_unusable_job_credential_is_refused_before_transport(actor, token):
    with pytest.raises(Refused) as refused:
        Registry(actor, token, lambda *_: pytest.fail("unexpected transport"))
    assert refused.value.code is Code.REGISTRY
    assert str(refused.value) == "job credential unavailable"


def fake_token(fixture, body, status=200):
    def reply(url, headers):
        if url.startswith(TOKEN_URL + "?"):
            fixture.issued += 1
            return Response(status, body)
        return fixture.pull(url, headers)

    fixture.build = reply


NOW = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    "data,cache_for",
    [
        ({"access_token": "ABC+/=._~-"}, 60),
        ({"token": "ABC", "access_token": "ABC", "expires_in": 1}, 1),
        (
            {
                "token": "ok",
                "expires_in": 30,
                "issued_at": (NOW - timedelta(seconds=29)).isoformat(),
            },
            1,
        ),
        (
            {
                "token": "ok",
                "expires_in": 5,
                "issued_at": (NOW + timedelta(seconds=30)).isoformat(),
            },
            5,
        ),
    ],
)
def test_token_refreshes_at_exact_effective_expiry(data, cache_for):
    fixture = Exchange()
    fixture.now = 15
    fixture.client = Registry(
        "actor", "job", fixture.get, clock=lambda: fixture.now, wall_clock=lambda: NOW
    )
    fake_token(fixture, json.dumps(data).encode())
    assert fixture.fetch() == b"ok"
    fixture.now += cache_for - 0.001
    assert fixture.fetch() == b"ok"
    assert fixture.issued == 1
    fixture.now = 15 + cache_for
    assert fixture.fetch() == b"ok"
    assert fixture.issued == 2


@pytest.mark.parametrize(
    "status,data,reason",
    [
        (403, {}, "token exchange refused"),
        (200, {"token": 7}, "invalid pull token"),
        (200, {"token": "not valid"}, "invalid pull token"),
        (200, {"token": "one", "access_token": "two"}, "invalid pull token"),
        (200, {"token": "ok", "expires_in": 0}, "invalid token lifetime"),
        (200, {"token": "ok", "expires_in": True}, "invalid token lifetime"),
        (200, {"token": "ok", "issued_at": "bad"}, "invalid token issue time"),
        (
            200,
            {"token": "ok", "issued_at": "2026-01-01T00:00:00"},
            "invalid token issue time",
        ),
        (
            200,
            {"token": "ok", "expires_in": 60, "issued_at": "2025-12-31T23:59:00Z"},
            "expired pull token",
        ),
    ],
)
def test_refused_token_ends_at_exchange(status, data, reason):
    fixture = Exchange()
    fixture.client = Registry(
        "actor", "job", fixture.get, clock=lambda: 0, wall_clock=lambda: NOW
    )
    fake_token(fixture, json.dumps(data).encode(), status)
    with pytest.raises(Refused) as refused:
        fixture.fetch()
    assert refused.value.code is Code.REGISTRY
    assert str(refused.value) == reason
    assert len(fixture.calls) == 2


@pytest.mark.parametrize("size", [65536, 65537])
def test_token_response_consumes_at_most_one_excess_byte(size):
    fixture = Exchange()
    token = b'{"token":"pass"}'.ljust(size)
    reads = []

    class ShortReads(Response):
        def read(self, n):
            reads.append(n)
            return super().read(min(n, 65536))

    def reply(url, headers):
        if url.startswith(TOKEN_URL + "?"):
            return ShortReads(200, token)
        return fixture.pull(url, headers)

    fixture.build = reply
    if size == 65536:
        assert fixture.fetch() == b"ok"
    else:
        with pytest.raises(Refused) as refused:
            fixture.fetch()
        assert str(refused.value) == "token response too large"
    assert reads[:2] == [65537, 1]


@pytest.mark.parametrize(
    "headers,reason",
    [
        ([("Content-Encoding", "gzip")], "encoded response refused"),
        (
            [("Content-Encoding", "identity"), ("content-encoding", "identity")],
            "ambiguous response header",
        ),
        (
            [("Content-Length", "26"), ("content-length", "26")],
            "ambiguous response header",
        ),
        (
            [("Transfer-Encoding", "chunked"), ("transfer-encoding", "chunked")],
            "ambiguous response header",
        ),
        (
            [("Content-Length", "26"), ("Transfer-Encoding", "chunked")],
            "invalid response length",
        ),
        ([("Content-Length", "٢٦")], "invalid response length"),
        ([("Content-Length", "+26")], "invalid response length"),
        ([("Content-Length", "00000000000000026")], "invalid response length"),
        ([("Transfer-Encoding", "identity")], "unsupported transfer encoding"),
    ],
)
def test_token_exchange_refuses_encoded_or_ambiguous_responses(headers, reason):
    fixture = Exchange()
    fixture.build = lambda url, request: (
        Response(200, b'{"token":"pull-synthetic"}', headers)
        if url.startswith(TOKEN_URL + "?")
        else fixture.pull(url, request)
    )
    with pytest.raises(Refused, match=reason):
        fixture.fetch()
    assert len(fixture.calls) == 2


@pytest.mark.parametrize(
    "headers",
    [[("Content-Length", "0000000000000026")], [("Transfer-Encoding", "Chunked")]],
)
def test_token_exchange_accepts_supported_framing(headers):
    fixture = Exchange()
    fixture.build = lambda url, request: (
        Response(200, b'{"token":"pull-synthetic"}', headers)
        if url.startswith(TOKEN_URL + "?")
        else fixture.pull(url, request)
    )
    assert fixture.fetch() == b"ok"


@pytest.mark.parametrize(
    "challenge",
    [
        None,
        "Basic",
        'Bearer realm="one",realm="two"',
        'Bearer realm="https://ghcr.io/token",service="foreign"',
    ],
)
def test_refused_challenge_has_safe_diagnostic(challenge):
    fixture = Exchange()
    headers = [] if challenge is None else [("WWW-Authenticate", challenge)]
    fixture.build = lambda *_: Response(401, headers=headers)
    with pytest.raises(Refused) as refused:
        fixture.fetch()
    assert refused.value.code is Code.REGISTRY
    assert str(refused.value) == "registry challenge refused"
    assert len(fixture.calls) == 1


def test_challenge_with_spaces_and_implicit_scope_uses_only_selected_package():
    fixture = Exchange()
    challenge = 'bEaReR realm="https://ghcr.io/token", service="ghcr.io"'
    fixture.build = lambda u, h: (
        fixture.pull(u, h)
        if h
        else Response(401, headers=[("WWW-Authenticate", challenge)])
    )
    assert fixture.fetch() == b"ok"
    assert (
        fixture.calls[1][0]
        == "https://ghcr.io/token?service=ghcr.io&scope=repository%3Astanimirivanov%2Fregistry-qualification-a-retained%2Freleases%3Apull"
    )


@pytest.mark.parametrize(
    "status,headers,reason",
    [
        (307, [], "blob delivery refused"),
        (
            307,
            [("Location", "https://pkg-containers.githubusercontent.com/a\x7f")],
            "blob delivery refused",
        ),
        (201, [], "registry read refused"),
        (200, [("Content-Encoding", "gzip")], "encoded response refused"),
        (
            200,
            [("Content-Encoding", "identity"), ("content-encoding", "identity")],
            "ambiguous response header",
        ),
    ],
)
def test_registry_refusal_ends_before_next_request(status, headers, reason):
    fixture = Exchange()
    fixture.build = lambda *_: Response(status, headers=headers)
    with pytest.raises(Refused) as refused:
        fixture.fetch()
    assert refused.value.code is Code.REGISTRY
    assert str(refused.value) == reason
    assert len(fixture.calls) == 1


@pytest.mark.parametrize(
    "package,kind,digest",
    [
        ("other", "blobs", sha(b"")),
        (RELEASES, "tags", sha(b"")),
        (RELEASES, "blobs", "latest"),
    ],
)
def test_invalid_request_never_reaches_transport(package, kind, digest):
    fixture = Exchange()
    with pytest.raises(Refused) as refused, fixture.client.fetch(package, kind, digest):
        pytest.fail("unexpected response")
    assert str(refused.value) == "registry request refused"
    assert fixture.calls == []


def record_connection(monkeypatch, outcome):
    import http.client
    from email.message import Message
    from unittest.mock import Mock

    calls = []
    tls_socket = Mock(spec=ssl.SSLSocket)
    response = Mock(spec=http.client.HTTPResponse)
    response.status, response.headers = 200, Message()
    response.isclosed.side_effect = [False, True]
    response.read1.return_value = b"x"

    class Connection:
        def __init__(self, host, *, timeout, context):
            assert host == "ghcr.io"
            assert timeout == 20
            assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
            self.sock = None
            self.auto_open = 1

        def connect(self):
            if outcome == "connection-error":
                raise OSError("fixture connection failure")
            if outcome == "complete":
                self.sock = tls_socket

        def request(self, method, path, *, headers):
            assert self.auto_open == 0
            assert tls_socket.settimeout.call_args.args == (20,)
            calls.append((method, path, dict(headers)))

        def getresponse(self):
            return response

        def close(self):
            calls.append("closed")

    monkeypatch.setattr(http.client, "HTTPSConnection", Connection)
    return tls_socket, response, calls


@pytest.mark.parametrize("outcome", ["complete", "missing-tls", "connection-error"])
def test_https_request_uses_bounded_verified_connection(monkeypatch, outcome):
    from handoff import Refused
    from handoff.errors import Code
    from handoff.registry import Registry
    from test_acquisition import RELEASES, sha

    digest = sha(b"x")
    tls_socket, response, calls = record_connection(monkeypatch, outcome)
    client = Registry("actor", "job", clock=lambda: 0.0)
    if outcome == "complete":
        with client.fetch(RELEASES, "blobs", digest) as body:
            assert body.read(1) == b"x"
            assert body.read(1) == b""
        assert calls == [("GET", f"/v2/{RELEASES}/blobs/{digest}", {}), "closed"]
        response.read1.assert_called_once_with(1)
        response.close.assert_called_once_with()
        tls_socket.shutdown.assert_called_once_with(socket.SHUT_RDWR)
    elif outcome == "missing-tls":
        with pytest.raises(Refused) as refused, client.fetch(RELEASES, "blobs", digest):
            pytest.fail("unexpected response")
        assert refused.value.code is Code.REGISTRY
        assert str(refused.value) == "TLS connection unavailable"
    else:
        with (
            pytest.raises(OSError, match="fixture connection failure"),
            client.fetch(RELEASES, "blobs", digest),
        ):
            pytest.fail("unexpected response")
    assert calls[-1] == "closed"


@pytest.mark.parametrize("read_result", [b"x", b"", OSError("socket closed")])
def test_native_read_reports_deadline_when_socket_io_finishes_at_expiry(
    monkeypatch, read_result
):
    elapsed = 0.0
    _, response, _ = record_connection(monkeypatch, "complete")

    def finish_read(_):
        nonlocal elapsed
        elapsed = 300.0
        if isinstance(read_result, OSError):
            raise read_result
        return read_result

    response.read1.side_effect = finish_read
    client = Registry("actor", "job", clock=lambda: elapsed)
    with client.fetch(RELEASES, "blobs", sha(b"x")) as body:
        try:
            with pytest.raises(Refused) as refused:
                body.read(1)
            assert refused.value.code is Code.DEADLINE
        finally:
            # Observe the read's refusal before the response context's own check.
            elapsed = 299.0
