"""Synthetic OCI object graphs and registry exchanges for acquisition tests."""

import io
import json
from contextlib import contextmanager
from pathlib import Path

from handoff.acquire import Limits, acquire
from handoff.registry import Registry

from acquisition_wire import (
    ARGO,
    BUNDLE,
    CONFIG,
    EMPTY,
    LAYER,
    MANIFEST,
    REGISTRY,
    RELEASES,
    TOKEN_URL,
    Response,
    encoded,
    ref,
    sha,
)

DEFAULT_LIMITS = Limits()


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
