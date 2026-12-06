"""Generate wire variations independently of the acquisition implementation."""

from urllib.parse import urlsplit
import pytest
from hypothesis import given, strategies as st
from handoff import Refused
from test_acquisition import Graph, Exchange, Response, RELEASES


@given(st.permutations(["realm", "scope", "service"]))
def test_challenge_parameter_order_preserves_scope(fields):
    fixture = Exchange()
    values = {
        "realm": "https://ghcr.io/token",
        "service": "ghcr.io",
        "scope": f"repository:{RELEASES}:pull",
    }

    def reply(url, headers):
        if not headers:
            challenge = "Bearer " + ",".join(
                f'{name}="{values[name]}"' for name in fields
            )
            return Response(401, headers=[("WWW-Authenticate", challenge)])
        return fixture.pull(url, headers)

    fixture.build = reply
    assert fixture.fetch() == b"ok"
    assert [urlsplit(url).path for url, _ in fixture.calls].count("/token") == 1


@given(st.one_of(st.booleans(), st.integers(max_value=-1), st.text(), st.none()))
def test_descriptor_size_must_be_a_nonnegative_integer(size):
    graph = Graph(provenance_change=lambda fields: fields["subject"].update(size=size))
    with pytest.raises(Refused):
        graph.stream()
