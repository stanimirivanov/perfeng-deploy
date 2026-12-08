"""Offline M1 acquisition: no package grants, registry or cluster required."""

import hashlib
import io
import json
import tarfile
import unittest
import pytest
from contextlib import contextmanager
from dataclasses import replace
from email.message import Message
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from handoff import Refused
from handoff.acquire import Limits, acquire
from handoff.registry import Registry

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
DEFAULT_LIMITS = Limits()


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


class Graph:
    """Independent byte inventory and registry responses for a synthetic release."""

    def __init__(
        self,
        config_change=None,
        provenance_change=None,
        payload=None,
        *,
        layer_sizes=None,
    ):
        self.objects = {}
        self.paths = []
        self.bytes = {}

        def add(pkg, kind, media, data):
            digest = sha(data)
            self.objects[f"https://{REGISTRY}/v2/{pkg}/{kind}/{digest}"] = data
            self.bytes[digest] = data
            return {"mediaType": media, "size": len(data), "digest": digest}

        def manifest(pkg, config, layer, **extra):
            return add(
                pkg,
                "manifests",
                MANIFEST,
                encoded(
                    {
                        "schemaVersion": 2,
                        "mediaType": MANIFEST,
                        "config": config,
                        "layers": [layer],
                        **extra,
                    }
                ),
            )

        empty = add(ARGO, "blobs", EMPTY, b"{}")
        shared = add(ARGO, "blobs", LAYER, payload or b"private-payload-canary" * 8192)
        first_size, second_size = layer_sizes or (shared["size"], shared["size"])
        w = manifest(ARGO, empty, {**shared, "size": first_size})
        e = manifest(
            ARGO,
            empty,
            {**shared, "size": second_size},
            annotations={"test": "enrollment"},
        )
        cfg = {
            "format": "perfeng.release.v2",
            "targetCapabilities": ["gitops"],
            "workload": ref(ARGO, w["digest"]),
            "enrollment": ref(ARGO, e["digest"]),
        }
        if config_change:
            config_change(cfg)
        config = add(RELEASES, "blobs", CONFIG, encoded(cfg))
        self.installer = add(RELEASES, "blobs", LAYER, b"installer-canary")
        d = manifest(RELEASES, config, self.installer)
        empty = add(RELEASES, "blobs", EMPTY, b"{}")
        payload = add(RELEASES, "blobs", BUNDLE, b"synthetic bundle")
        fields = {"subject": d.copy(), "artifactType": BUNDLE}
        if provenance_change:
            provenance_change(fields)
        p = manifest(RELEASES, empty, payload, **fields)
        self.roots = ref(RELEASES, d["digest"]), ref(RELEASES, p["digest"])

    @contextmanager
    def get(self, url, headers):
        self.paths.append(url)
        body = self.objects[url]
        with Response(200, body, [("Content-Length", str(len(body)))]) as r:
            yield r

    def stream(self, limits=DEFAULT_LIMITS):
        out = io.BytesIO()
        acquire(Registry("actor", "synthetic", self.get), out, *self.roots, limits)
        return out.getvalue()


def with_cosign_referrer(graph, *, rebind=False):
    """Use the bytes captured at the Cosign writer's registry PUT for this graph."""
    raw = (
        Path(__file__)
        .with_name("fixtures")
        .joinpath("cosign-v3.0.2-referrer.json")
        .read_bytes()
    )
    digest = "sha256:c6161f2f7ecb19b844ee7c56a87aabaa19ea23a601aeb7c1f0237ea1f9c178ca"
    assert sha(raw) == digest
    if rebind:
        subject = graph.roots[0].split("@", 1)[1]
        manifest = json.loads(raw)
        manifest["subject"].update(digest=subject, size=len(graph.bytes[subject]))
        raw = encoded(manifest)
        digest = sha(raw)
    previous = graph.roots[1].split("@", 1)[1]
    del graph.bytes[previous]
    del graph.objects[f"https://ghcr.io/v2/{RELEASES}/manifests/{previous}"]
    graph.bytes[digest] = raw
    graph.objects[f"https://ghcr.io/v2/{RELEASES}/manifests/{digest}"] = raw
    graph.roots = graph.roots[0], ref(RELEASES, digest)
    return graph


class GraphTests(unittest.TestCase):
    def test_exact_closed_graph(self):
        graph = Graph()
        with tarfile.open(fileobj=io.BytesIO(graph.stream())) as archive:
            members = archive.getmembers()
            self.assertTrue(all(m.isfile() and m.mtime == 0 for m in members))
            expected = {
                "blobs/sha256/" + d[7:]: data for d, data in graph.bytes.items()
            }
            self.assertCountEqual([member.name for member in members], expected.keys())
            for member in members:
                self.assertEqual(
                    archive.extractfile(member).read(), expected[member.name]
                )

    def test_digest_and_size_at_every_role(self):
        for url in Graph().objects:
            for mutation in (
                lambda b: b[:-1] + b"!",
                lambda b: b[:-1],
                lambda b: b + b"x",
            ):
                with self.subTest(url=url):
                    graph = Graph()
                    graph.objects[url] = mutation(graph.objects[url])
                    with self.assertRaises(Refused):
                        graph.stream()
                    self.assertEqual(graph.paths[-1], url)

    def test_input_scope_checked_before_any_request(self):
        for bad in ("foreign", "ghcr.io.other", "ghcr.io:8888", "user@ghcr.io"):
            graph = Graph()
            graph.roots = graph.roots[0], graph.roots[1].replace(REGISTRY, bad)
            with self.assertRaises(Refused):
                graph.stream()
            self.assertFalse(graph.paths)

    def test_transitive_refs_must_remain_in_argo(self):
        for bad in (
            "registry-qualification-b/argo",
            "registry-qualification-a-retained/argo-extra",
            "registry-qualification-a%2fargo",
            "registry-qualification-a-retained/releases",
        ):
            graph = Graph(
                config_change=lambda cfg, bad=bad: cfg.update(
                    enrollment=cfg["workload"].replace(
                        "registry-qualification-a-retained/argo", bad
                    )
                )
            )
            with self.assertRaises(Refused):
                graph.stream()
            self.assertFalse(any(f"/{ARGO}/" in u for u in graph.paths))

    def test_unknown_version_and_wrong_subject(self):
        for graph in (
            Graph(lambda c: c.update(format="unknown")),
            Graph(provenance_change=lambda f: f["subject"].update(size=1)),
            Graph(
                provenance_change=lambda f: f["subject"].update(
                    urls=["https://other.invalid"]
                )
            ),
        ):
            with self.assertRaises(Refused):
                graph.stream()

    def test_resource_limits(self):
        graph = Graph()
        length = len(graph.stream())
        for field, boundary in (
            ("archive", length),
            ("objects", len(graph.bytes)),
            ("layer", max(map(len, graph.bytes.values()))),
        ):
            graph.stream(replace(Limits(), **{field: boundary}))
            with self.assertRaises(Refused):
                graph.stream(replace(Limits(), **{field: boundary - 1}))
        with self.assertRaises(Refused):
            graph.stream(replace(Limits(), metadata=32))


class Exchange:
    def __init__(self):
        self.calls = []
        self.now = 0
        self.build = self.pull
        self.issued = 0
        self.client = Registry("actor", "job-canary", self.get, clock=lambda: self.now)

    def pull(self, url, headers):
        if url.startswith(TOKEN_URL + "?"):
            self.issued += 1
            return Response(
                200, encoded({"token": f"pull-{self.issued}", "expires_in": 10})
            )
        if "Authorization" in headers:
            return Response(200, b"ok")
        package = ARGO if ARGO in url else RELEASES
        return Response(
            401,
            headers=[
                (
                    "WWW-Authenticate",
                    f'Bearer realm="{TOKEN_URL}",service="ghcr.io",scope="repository:{package}:pull"',
                )
            ],
        )

    @contextmanager
    def get(self, url, headers):
        self.calls.append((url, dict(headers)))
        with self.build(url, headers) as r:
            yield r

    def fetch(self, package=RELEASES, kind="blobs"):
        with self.client.fetch(package, kind, sha(b"x")) as r:
            return r.read()


class TransportTests(unittest.TestCase):
    def test_token_scopes_cache_expiry_and_credential_boundaries(self):
        fixture = Exchange()
        for pkg in (RELEASES, RELEASES, ARGO):
            self.assertEqual(fixture.fetch(pkg), b"ok")
        fixture.now = 11
        fixture.fetch()
        exchanges = [(u, h) for u, h in fixture.calls if u.startswith(TOKEN_URL)]
        scopes = [parse_qs(urlsplit(u).query)["scope"] for u, h in exchanges]
        self.assertEqual(
            scopes, [[f"repository:{p}:pull"] for p in (RELEASES, ARGO, RELEASES)]
        )
        for u, h in fixture.calls:
            if u.startswith(TOKEN_URL):
                self.assertEqual(h, {"Authorization": "Basic YWN0b3I6am9iLWNhbmFyeQ=="})
            elif "Authorization" in h:
                self.assertIn(
                    h["Authorization"],
                    ["Bearer pull-2"]
                    if ARGO in u
                    else ["Bearer pull-1", "Bearer pull-3"],
                )

    def test_forbidden_challenges_stop_at_registry(self):
        base = f'Bearer realm="{TOKEN_URL}",service="ghcr.io"'
        for challenge in (
            base.replace("ghcr.io/token", "other.invalid/token"),
            base.replace("https:", "http:"),
            base.replace("/token", ":443/token"),
            base.replace('service="ghcr.io"', 'service="other"'),
            base + ',scope="repository:other:pull"',
            base + f',scope="repository:{RELEASES}:push"',
            base + ',service="ghcr.io"',
        ):
            with self.subTest(challenge=challenge):
                fixture = Exchange()
                fixture.build = lambda u, h, challenge=challenge: Response(
                    401, headers=[("WWW-Authenticate", challenge)]
                )
                with self.assertRaises(Refused):
                    fixture.fetch()
                self.assertEqual(len(fixture.calls), 1)

    def test_refused_token_or_replay(self):
        for status, body, count in [
            (307, b"", 2),
            (403, b"", 2),
            (200, b"bad", 2),
            (200, b"x" * 65537, 2),
            (200, b'{"token":"x"}', 3),
        ]:
            fixture = Exchange()

            def reply(url, headers, status=status, body=body, fixture=fixture):
                if url.startswith(TOKEN_URL):
                    return Response(
                        status, body, [("Location", "https://other.invalid/")]
                    )
                return fixture.pull(url, {})

            fixture.build = reply
            with self.assertRaises(Refused):
                fixture.fetch()
            self.assertEqual(len(fixture.calls), count)

    def test_signed_delivery_get_has_clean_headers_and_no_followup(self):
        target = (
            "https://pkg-containers.githubusercontent.com/object?sig=private-canary"
        )
        for status in (200, 307, 401):
            fixture = Exchange()

            def reply(url, headers, status=status, fixture=fixture):
                if url == target:
                    return Response(
                        status, b"ok", [("Location", "https://other.invalid/")]
                    )
                if headers.get("Authorization", "").startswith("Bearer"):
                    return Response(307, headers=[("Location", target)])
                return fixture.pull(url, headers)

            fixture.build = reply
            if status == 200:
                self.assertEqual(fixture.fetch(), b"ok")
            else:
                with self.assertRaises(Refused):
                    fixture.fetch()
            self.assertEqual(len(fixture.calls), 4)
            self.assertEqual(fixture.calls[-2][1]["Authorization"], "Bearer pull-1")
            self.assertEqual(fixture.calls[-1], (target, {}))

    def test_denied_redirects_make_zero_downstream_requests(self):
        host = "pkg-containers.githubusercontent.com"
        for kind, location in (
            ("manifests", f"https://{host}/a"),
            ("blobs", f"http://{host}/a"),
            ("blobs", f"https://{host}:444/a"),
            ("blobs", f"https://sub.{host}/a"),
            ("blobs", f"https://x@{host}/a"),
            ("blobs", f"https://{host}/a#x"),
        ):
            fixture = Exchange()
            fixture.build = lambda u, h, location=location: Response(
                307, headers=[("Location", location)]
            )
            with self.assertRaises(Refused):
                fixture.fetch(kind=kind)
            self.assertEqual(len(fixture.calls), 1)


class StreamBoundaries(unittest.TestCase):
    def test_large_layer_uses_bounded_chunks_and_memory(self):
        import tracemalloc

        CHUNK = 65536

        body = b"fixture-data" * 800000
        graph = Graph(payload=body)

        class ResponseWithBound(Response):
            def read(self, size=-1):
                if not 0 < size <= CHUNK:
                    raise AssertionError("unbounded read")
                return super().read(size)

        @contextmanager
        def get(url, headers):
            with ResponseWithBound(200, graph.objects[url]) as response:
                yield response

        class Sink:
            def write(self, block):
                return len(block)

        registry = Registry("actor", "job-canary", get)
        Sink.flush = lambda self: None
        tracemalloc.start()
        try:
            acquire(registry, Sink(), *graph.roots)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 1024 * 1024)

    def test_transfer_limit_and_short_write(self):
        graph = Graph()
        with self.assertRaisesRegex(Refused, "transfer limit"):
            graph.stream(replace(DEFAULT_LIMITS, transfer=1))

        class ShortWriter:
            def write(self, block):
                return len(block) - 1

        with self.assertRaisesRegex(Refused, "short output write"):
            acquire(
                Registry("actor", "job-canary", graph.get), ShortWriter(), *graph.roots
            )

    def test_json_refusal_reasons(self):
        from handoff.canonical_json import parse_json

        cases = [
            (b'{"obj":{"secret":1,"secret":2}}', "duplicate JSON field"),
            (b'{"secret":}', "invalid JSON metadata"),
            (b'{"secret":"\xff"}', "invalid JSON metadata"),
            (b"[]", "expected metadata object"),
        ]
        for number in (b"NaN", b"Infinity", b"-Infinity", b"1e999", b"-1e999"):
            cases.append((b'{"nested":[' + number + b"]}", "non-finite JSON number"))

        for raw, reason in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(Refused) as refused:
                    parse_json(raw)
                self.assertEqual(str(refused.exception), reason)

    def test_finite_json_numbers(self):
        from handoff.canonical_json import parse_json

        self.assertEqual(
            parse_json(b'{"values":[1.25,1e308,-2e-2,9007199254740993]}'),
            {"values": [1.25, 1e308, -0.02, 9007199254740993]},
        )

    def test_untrusted_size(self):
        graph = Graph()
        installer = next(
            url for url in graph.objects if url.endswith(graph.installer["digest"])
        )
        for body in (b"too long" * 10, b"x"):

            @contextmanager
            def get(url, headers, body=body):
                with Response(
                    200, body if url == installer else graph.objects[url]
                ) as response:
                    yield response

            with self.assertRaises(Refused):
                acquire(
                    Registry("actor", "job-canary", get), io.BytesIO(), *graph.roots
                )


@pytest.mark.parametrize(
    "sizes,expected_fetches,reason",
    [
        ((3, 4), 1, "object limit or size mismatch"),
        ((5, 4), 1, "object integrity mismatch"),
        ((4, 5), 2, "conflicting descriptor"),
        ((4, 4), 2, "object limit or size mismatch"),
    ],
)
def test_headerless_layer_enforces_descriptor_size_on_each_fetch(
    sizes, expected_fetches, reason
):
    payload = b"data"
    graph = Graph(payload=payload, layer_sizes=sizes)
    url = f"https://{REGISTRY}/v2/{ARGO}/blobs/{sha(payload)}"
    layer_fetches = 0

    @contextmanager
    def headerless(request_url, headers):
        nonlocal layer_fetches
        body = graph.objects[request_url]
        if request_url == url:
            layer_fetches += 1
            if sizes == (4, 4) and layer_fetches == 2:
                body += b"!"
        with Response(200, body) as response:
            yield response

    with pytest.raises(Refused, match=reason):
        acquire(Registry("actor", "synthetic", headerless), io.BytesIO(), *graph.roots)
    assert layer_fetches == expected_fetches


def test_stage_readback_uses_only_candidate_locations_and_retains_logical_bindings():
    graph = Graph()
    graph.objects = {
        url.replace("qualification-a-retained/", "qualification-a/"): data
        for url, data in graph.objects.items()
    }
    acquire(Registry.for_staging("actor", "job", graph.get), io.BytesIO(), *graph.roots)
    assert all("qualification-a-retained/" not in url for url in graph.paths)
    for index in (0, 1):
        roots = list(graph.roots)
        roots[index] = roots[index].replace(
            "qualification-a-retained/", "qualification-a/"
        )
        with pytest.raises(Refused, match="package refused"):
            acquire(Registry("actor", "job", graph.get), io.BytesIO(), *roots)
