"""Generate wire variations independently of the acquisition implementation."""

from urllib.parse import urlsplit
import pytest
from hypothesis import given, strategies as st
from handoff import Refused
from test_acquisition import BUNDLE, Graph, Exchange, Response, RELEASES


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


def replace_root(graph, index, change):
    """Republish a synthetic root, updating the provenance subject if needed."""
    import json
    from test_acquisition import sha, ref, encoded

    old_digest = graph.roots[index].split("@")[1]
    url = f"https://ghcr.io/v2/{RELEASES}/manifests/"
    doc = json.loads(graph.objects[url + old_digest])
    change(doc)
    data = encoded(doc)
    digest = sha(data)
    graph.objects[url + digest] = data
    roots = list(graph.roots)
    roots[index] = ref(RELEASES, digest)
    graph.roots = tuple(roots)
    if index == 0:
        replace_root(
            graph, 1, lambda prov: prov["subject"].update(digest=digest, size=len(data))
        )


@pytest.mark.parametrize(
    "index,edit,reason",
    [
        (
            1,
            lambda m: m["config"].update(artifactType="other"),
            "unsupported OCI descriptor",
        ),
        (
            1,
            lambda m: m["config"].update(artifactType=None),
            "unsupported OCI descriptor",
        ),
        (
            1,
            lambda m: m["subject"].update(artifactType=BUNDLE),
            "unsupported OCI descriptor",
        ),
        (
            1,
            lambda m: m["layers"][0].update(artifactType=BUNDLE),
            "unsupported OCI descriptor",
        ),
        (
            0,
            lambda m: m["config"].update(artifactType=BUNDLE),
            "unsupported OCI descriptor",
        ),
        (0, lambda m: m.update(schemaVersion=2.0), "unsupported OCI manifest"),
        (0, lambda m: m.update(schemaVersion=3), "unsupported OCI manifest"),
        (
            0,
            lambda m: m.update(mediaType="application/json"),
            "unsupported OCI manifest",
        ),
        (0, lambda m: m.update(subject={}), "unsupported OCI manifest"),
        (0, lambda m: m.update(artifactType="other"), "unexpected artifact type"),
        (0, lambda m: m.update(layers=[]), "expected one layer"),
        (0, lambda m: m.update(layers={}), "expected one layer"),
        (
            0,
            lambda m: m["layers"][0].update(mediaType="other"),
            "unsupported OCI descriptor",
        ),
        (
            0,
            lambda m: m["config"].update(digest="sha256:abcd"),
            "invalid OCI descriptor",
        ),
        (0, lambda m: m["config"].update(size=False), "invalid OCI descriptor"),
        (0, lambda m: m["config"].update(size=-1), "invalid OCI descriptor"),
        (
            1,
            lambda m: m["subject"].update(size=0),
            "provenance subject or type mismatch",
        ),
    ],
)
def test_bad_root_manifest_names_the_failed_validation(index, edit, reason):
    graph = Graph()
    replace_root(graph, index, edit)
    with pytest.raises(Refused) as refused:
        graph.stream()
    assert str(refused.value) == reason


def test_acquisition_preserves_cosign_3_0_2_referrer_bytes():
    """Capture from Cosign v3.0.2 WriteAttestationNewBundleFormat on Graph's descriptor."""
    import io
    import tarfile
    from pathlib import Path
    from test_acquisition import ref, sha

    graph = Graph()
    raw = (
        Path(__file__)
        .with_name("fixtures")
        .joinpath("cosign-v3.0.2-referrer.json")
        .read_bytes()
    )
    # Independent reference recorded at the writer's registry PUT.
    digest = "sha256:c6161f2f7ecb19b844ee7c56a87aabaa19ea23a601aeb7c1f0237ea1f9c178ca"
    graph.objects[f"https://ghcr.io/v2/{RELEASES}/manifests/{digest}"] = raw
    graph.roots = graph.roots[0], ref(RELEASES, digest)
    with tarfile.open(fileobj=io.BytesIO(graph.stream())) as archive:
        assert archive.extractfile("blobs/sha256/" + digest[7:]).read() == raw
        layer = b"synthetic bundle"
        assert archive.extractfile("blobs/sha256/" + sha(layer)[7:]).read() == layer


def test_optional_oci_fields_and_zero_byte_blob_are_accepted():
    from test_acquisition import CONFIG, sha

    graph = Graph()

    def qualify(doc):
        doc.update(artifactType=CONFIG, annotations={"test": "example"})
        doc["config"]["annotations"] = {}
        doc["layers"][0].update(digest=sha(b""), size=0, annotations={})

    replace_root(graph, 0, qualify)
    graph.objects[f"https://ghcr.io/v2/{RELEASES}/blobs/{sha(b'')}"] = b""
    replace_root(graph, 1, lambda doc: doc.update(annotations={}))
    assert graph.stream()


@pytest.mark.parametrize(
    "settings",
    [{"targetCapabilities": [1]}, {"targetCapabilities": [""]}, {"extra": 1}],
)
def test_unsupported_config_stops_at_release_package(settings):
    graph = Graph(config_change=lambda cfg: cfg.update(settings))
    with pytest.raises(Refused) as refused:
        graph.stream()
    assert str(refused.value) == "unsupported release config"
    assert all(f"/{RELEASES}/" in path for path in graph.paths)


@pytest.mark.parametrize(
    "headers,reason",
    [
        ([("Content-Length", "１２")], "invalid response length"),
        ([("Content-Length", "-1")], "invalid response length"),
        ([("Content-Length", "0" * 17)], "invalid response length"),
        (
            [("Content-Length", "5"), ("Transfer-Encoding", "chunked")],
            "invalid response length",
        ),
        (
            [("Content-Length", "5"), ("content-length", "5")],
            "ambiguous response header",
        ),
        ([("Content-Length", "0000000000000000")], "object limit or size mismatch"),
    ],
)
def test_metadata_http_framing(headers, reason):
    from contextlib import contextmanager
    import io
    from handoff.acquire import acquire
    from handoff.registry import Registry

    graph = Graph()

    @contextmanager
    def get(url, request):
        with Response(200, graph.objects[url], headers) as response:
            yield response

    with pytest.raises(Refused) as refused:
        acquire(Registry("actor", "job", get), io.BytesIO(), *graph.roots)
    assert str(refused.value) == reason


def test_archive_has_deterministic_mode_and_exact_end_marker():
    import io
    import tarfile

    data = Graph().stream()
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        members = archive.getmembers()
        assert {member.mode for member in members} == {0o400}
        end = sum(512 + ((member.size + 511) // 512) * 512 for member in members)
    assert data[end:] == bytes(1024)


@pytest.mark.parametrize(
    "limit,reason",
    [
        ("archive", "archive limit exceeded"),
        ("objects", "object count exceeded"),
        ("metadata", "object limit exceeded"),
    ],
)
def test_acquisition_reserves_first_complete_member_before_output(limit, reason):
    from dataclasses import replace
    import io
    from handoff.acquire import Limits, acquire
    from handoff.registry import Registry

    graph = Graph()
    first = len(graph.bytes[graph.roots[0].split("@")[1]])
    minimum = 512 + 512 * ((first + 511) // 512) + 1024
    bound = {"archive": minimum - 1, "objects": 0, "metadata": first - 1}[limit]
    out = io.BytesIO()
    with pytest.raises(Refused) as refused:
        acquire(
            Registry("actor", "job", graph.get),
            out,
            *graph.roots,
            replace(Limits(), **{limit: bound}),
        )
    assert str(refused.value) == reason
    assert out.getvalue() == b""


def test_repeated_digest_cannot_change_media_type():
    graph = Graph()

    def borrow_config(doc):
        layer = doc["layers"][0]
        layer.update(size=doc["config"]["size"], digest=doc["config"]["digest"])

    replace_root(graph, 0, borrow_config)
    with pytest.raises(Refused) as refused:
        graph.stream()
    assert str(refused.value) == "conflicting descriptor"


def test_empty_config_is_checked_after_byte_verification():
    from test_acquisition import sha

    graph = Graph()
    raw = b"null"
    replace_root(graph, 1, lambda m: m["config"].update(size=len(raw), digest=sha(raw)))
    graph.objects[f"https://ghcr.io/v2/{RELEASES}/blobs/{sha(raw)}"] = raw
    with pytest.raises(Refused) as refused:
        graph.stream()
    assert str(refused.value) == "invalid OCI empty config"


@pytest.mark.parametrize("size_header", [True, False])
def test_cumulative_transfer_counts_every_byte_including_repeated_content(size_header):
    from contextlib import contextmanager
    from dataclasses import replace
    import io
    from handoff.acquire import Limits, acquire
    from handoff.registry import Registry

    graph = Graph()
    graph.stream()
    total = sum(len(graph.objects[url]) for url in graph.paths)

    @contextmanager
    def get(url, headers):
        data = graph.objects[url]
        fields = [("Content-Length", str(len(data)))] if size_header else []
        with Response(200, data, fields) as response:
            yield response

    def read(budget):
        acquire(
            Registry("actor", "job", get),
            io.BytesIO(),
            *graph.roots,
            replace(Limits(), transfer=budget),
        )

    read(total)
    with pytest.raises(Refused) as refused:
        read(total - 1)
    assert str(refused.value) == "transfer limit exceeded"


@pytest.mark.parametrize(
    "reference,reason",
    [
        ("ghcr.io/foreign/releases@latest", "package refused"),
        (None, "package refused"),
        (f"ghcr.io/{RELEASES}@latest", "digest reference required"),
    ],
)
def test_root_selection_diagnostic_precedes_network(reference, reason):
    from handoff.errors import Code

    graph = Graph()
    graph.roots = reference, graph.roots[1]
    with pytest.raises(Refused) as refused:
        graph.stream()
    assert refused.value.code is Code.REGISTRY
    assert str(refused.value) == reason
    assert graph.paths == []
