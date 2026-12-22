"""Recorded Infrastructure worker. Only loopback TLS and ephemeral test keys."""

from base64 import b64decode
from hashlib import sha256
from http.client import HTTPSConnection
import json
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from acquisition_wire import certificate, local_registry
from activation.session import save
from installer.deliveries import DOCKER, request
from installer.reader import BLOBS, BODY, DIGEST, IMAGE, NAME, NS, PACKAGE


def fetch(port, context, path, auth=None):
    client = HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
    headers = {"Host": "ghcr.io"}
    if auth:
        headers["Authorization"] = "Basic " + auth
    try:
        client.request("GET", path, headers=headers)
        response = client.getresponse()
        assert response.status == (200 if auth else 401)
        return response.read()
    finally:
        client.close()


def download(port, context, manifest, auth):
    raw = fetch(port, context, manifest, auth)
    assert "sha256:" + sha256(raw).hexdigest() == DIGEST
    selected = json.loads(raw)
    blobs = []
    for item in [selected["config"], *selected["layers"]]:
        data = fetch(port, context, f"/v2/{PACKAGE}/blobs/{item['digest']}", auth)
        assert (
            len(data) == item["size"]
            and "sha256:" + sha256(data).hexdigest() == item["digest"]
        )
        blobs.append(data)
    config = json.loads(blobs[0])
    assert (config["os"], config["architecture"]) == ("linux", "amd64")
    assert config["rootfs"]["diff_ids"] == [
        "sha256:" + sha256(layer).hexdigest() for layer in blobs[1:]
    ]
    return raw, blobs


def pull(w, endpoint, metadata, record):
    selected = json.loads((w.session / "image-reader.json").read_bytes())
    assert selected["descriptor"] == w.digest and selected["image"] == IMAGE
    manifest = f"/v2/{PACKAGE}/manifests/{DIGEST}"
    objects = {
        manifest: BODY,
        **{f"/v2/{PACKAGE}/blobs/{d}": b for d, b in BLOBS.items()},
    }

    def serve(req, reply):
        assert req.host == "ghcr.io" and req.target in objects and not req.cookie
        reply.headers = []
        reply.status, reply.data = 401, b""
        if req.auth == "Basic " + w.registry_auth:
            reply.status, reply.data = 200, objects[req.target]

    def read():
        value = request(endpoint, w.resources.tokens["kubelet"], NAME)
        assert value["metadata"] == metadata
        return value

    assert not w.cache
    record("worker_cache_before", len(w.cache))
    with TemporaryDirectory() as tmp:
        cert = certificate(Path(tmp), names="IP:127.0.0.1")
        context = ssl.create_default_context(cafile=str(cert))
        with local_registry(SimpleNamespace(objects={}), cert, change=serve) as (
            port,
            _,
            requests,
        ):
            fetch(port, context, manifest)
            config = json.loads(b64decode(read()["data"][DOCKER]))
            w.cache[IMAGE] = download(
                port, context, manifest, config["auths"]["ghcr.io"]["auth"]
            )
            assert len(requests) == 4
            record("worker_gets", len(requests))
    current = read()["metadata"]
    record("worker_pulls", len(w.cache))
    uid = w.api.cluster_uid
    save(w.enrollment / "first-create" / (uid + ".worker.json"), w.worker)
    # Replay the provider wire format only inside the synthetic test enrollment.
    scope = dict(
        descriptor=w.digest,
        targetUid=uid,
        workerUid=w.worker["uid"],
        image=selected["image"],
        namespace=NS,
        secret=NAME,
        object={k: current[k] for k in ("uid", "resourceVersion")},
        cache="absent",
        result="pulled",
        source="live-worker",
    )
    w.sign(w.enrollment / "cold-worker.jwt", scope)
    return scope
