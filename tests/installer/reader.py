"""Synthetic checkout, isolated registry, and Infrastructure pull observations."""

from base64 import urlsafe_b64encode
from hashlib import sha256
import io
import tarfile
import json
from pathlib import Path
import socket
import subprocess
import time
from unittest.mock import MagicMock
import jwt
import yaml
from cryptography.hazmat.primitives.asymmetric import ec

from checkout_fixtures import release
from handoff.models import Record

NS = "perf-platform"
NAME = "perfeng-control-plane-registry"
PACKAGE = "stanimirivanov/perfeng-control-plane"


def image_objects():
    """A deterministic synthetic linux/amd64 image with a real config and tar layer."""
    blobs = {}

    def member(kind, raw):
        digest = "sha256:" + sha256(raw).hexdigest()
        blobs[digest] = raw
        return dict(
            mediaType="application/vnd.oci.image." + kind, digest=digest, size=len(raw)
        )

    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        archive.addfile(tarfile.TarInfo("offline-fixture"))
    layer = member("layer.v1.tar", stream.getvalue())
    config = dict(
        architecture="amd64",
        os="linux",
        rootfs=dict(type="layers", diff_ids=[layer["digest"]]),
    )
    manifest = dict(
        schemaVersion=2,
        mediaType="application/vnd.oci.image.manifest.v1+json",
        config=member("config.v1+json", json.dumps(config).encode()),
        layers=[layer],
    )
    return json.dumps(manifest).encode(), blobs


BODY, BLOBS = image_objects()
DIGEST = "sha256:" + sha256(BODY).hexdigest()
IMAGE = "ghcr.io/" + PACKAGE + "@" + DIGEST


def image_release():
    value = release()
    value.selection["runtimeTemplates"]["deployment"] = "unused"
    value.selection["stages"].insert(1, "preparation")
    value.graph[0].manifest["spec"]["destination"]["namespace"] = NS
    value.applications[1]["namespace"] = NS
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "control-plane", "namespace": NS},
        "spec": {
            "template": {
                "spec": {
                    "containers": [{"name": "control-plane", "image": IMAGE}],
                    "imagePullSecrets": [{"name": NAME}],
                }
            }
        },
    }
    value.graph[1] = Record("service", value.revision, "workloads", NS, deployment)
    job = yaml.safe_load(Path("release/preparation/migration.yaml").read_text())
    job["metadata"]["annotations"] = {"perfeng.io/source-revision": value.revision}
    job["spec"]["template"]["spec"]["containers"][0]["image"] = IMAGE
    value.native.append(
        Record("named-preparation", value.revision, "preparation", NS, job)
    )
    for name, kind, owner, source in [
        (NAME, "Secret", "Infrastructure and Operations", "external"),
        ("perfeng-control-plane-database", "Secret", "Database", "generated"),
        ("perfeng-checkout-439-postgres-ca", "ConfigMap", "Database", "external"),
    ]:
        value.deliveries["inputs"].append(
            dict(
                name=name,
                namespace=NS,
                kind=kind,
                role=owner,
                source=source,
                stage="preparation",
                procedure="Enroll a synthetic input",
            )
        )
    return value


def uri(data):
    raw = (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()
    return "ni:///sha-256;" + urlsafe_b64encode(sha256(raw).digest()).decode().rstrip(
        "="
    )


def cold_evidence(root, change):
    uid = json.loads((root / "registration").read_bytes())["kubeSystemUid"]
    (root / "first-create" / (uid + ".worker.json")).write_text(
        json.dumps(
            {"name": "worker", "uid": "old" if change == "worker" else "worker-1"}
        )
    )
    descriptor = json.loads((root / "receipt.json").read_bytes())["descriptor"].split(
        "@"
    )[1]
    scope = dict(
        descriptor=descriptor,
        targetUid=uid,
        workerUid="worker-1",
        image=IMAGE,
        namespace=NS,
        secret=NAME,
        object={"uid": "original", "resourceVersion": "12"},
        cache="absent",
        result="pulled",
        source="live-worker",
    )
    scope.update(
        {
            "warm": {"cache": "present"},
            "recorded": {"source": "recorded"},
            "image": {"image": "wrong"},
            "target": {"targetUid": "other"},
        }.get(change, {})
    )
    key = ec.generate_private_key(ec.SECP256R1())
    issuer = uri([uid, "Infrastructure"])
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    (root / "stage-owner-jwks.json").write_text(
        json.dumps({"keys": [{**jwk, "kid": issuer}]})
    )
    now = int(time.time())
    token = jwt.encode(
        dict(
            sub=uri(scope),
            iss=issuer,
            aud="https://github.com/stanimirivanov/perfeng-deploy#verify-stage",
            iat=now - 60,
            exp=now - 1 if change == "expired" else now + 600,
        ),
        key,
        algorithm="ES256",
        headers={"typ": "perfeng-stage-evidence+jwt"},
    )
    (root / "cold-worker.jwt").write_text(token)


def metadata(monkeypatch, change):
    original = subprocess.Popen
    run = subprocess.run

    def proxy(cmd, **kwargs):
        if "proxy" not in cmd:
            return original(cmd, **kwargs)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(cmd[cmd.index("--unix-socket") + 1])
        return MagicMock()

    def read(cmd, **kwargs):
        if Path(cmd[0]).name != "curl":
            return run(cmd, **kwargs)
        assert any("PartialObjectMetadata" in arg for arg in cmd)
        assert cmd[-1].endswith("/secrets/" + NAME)
        meta = dict(
            name=NAME,
            namespace=NS,
            uid="replaced" if change == "secret" else "original",
            resourceVersion="12",
        )
        body = json.dumps(
            dict(
                apiVersion="meta.k8s.io/v1", kind="PartialObjectMetadata", metadata=meta
            )
        ).encode()
        return subprocess.CompletedProcess(cmd, 0, body + b"\n200")

    monkeypatch.setattr(subprocess, "Popen", proxy)
    monkeypatch.setattr(subprocess, "run", read)


def registry_fixture(tmp_path, change):
    from types import SimpleNamespace
    from acquisition_wire import BASIC, bearer, certificate, local_registry

    def exchange(request, reply):
        if (
            request.target.startswith("/token?")
            and request.auth == BASIC
            and change != "permission"
        ):
            reply.status = 200
            reply.data = json.dumps({"token": bearer(PACKAGE)[7:]}).encode()

    url = f"https://ghcr.io/v2/{PACKAGE}/manifests/{DIGEST}"
    objects = {url: b"wrong" if change == "digest" else BODY}
    return local_registry(
        SimpleNamespace(objects=objects), certificate(tmp_path), change=exchange
    )


def installation_release():
    """One graph through root reconciliation, foundation delivery and Database Jobs."""
    from copy import deepcopy
    from activation.stage import SERVER, consumer, input_row

    value = image_release()
    value.selection["stages"].insert(1, "foundations")
    value.graph.append(
        value.graph[0]._replace(
            manifest={"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}}
        )
    )
    for app, role, inputs in (
        (
            "postgres",
            "Database",
            {
                "perfeng-postgres-auth": ["password"],
                "perfeng-checkout-439-postgres-server-tls": ["tls.crt", "tls.key"],
            },
        ),
        ("seaweedfs", "Storage and Operations", {SERVER: ["s3.json"]}),
    ):
        name = "perfeng-checkout-439-" + app
        child = deepcopy(value.graph[0])
        child.manifest["metadata"]["name"] = name
        value.graph.append(child)
        value.applications.append(
            {**value.applications[1], "name": name, "stage": "foundations"}
        )
        pod = consumer(app, "foundations", [], value.revision)
        template = pod.manifest["spec"]
        template["containers"][0].pop("envFrom")
        template["volumes"] = []
        for secret, keys in inputs.items():
            value.deliveries["inputs"].append(
                input_row(secret, "Secret", role, source="external")
            )
            value.deliveries["contracts"].append(
                dict(
                    application=name,
                    revision=value.revision,
                    namespace=NS,
                    kind="Secret",
                    name=secret,
                    keys=keys,
                )
            )
            template["volumes"].append(
                dict(
                    name=secret,
                    secret=dict(
                        secretName=secret, items=[dict(key=k, path=k) for k in keys]
                    ),
                )
            )
        pod.manifest.update(
            apiVersion="apps/v1",
            kind="StatefulSet",
            spec={"template": {"spec": template}},
        )
        value.graph.append(pod._replace(application=name))
    for step in ("database-roles", "keycloak-database"):
        job = yaml.safe_load(Path(f"release/preparation/{step}.yaml").read_text())
        value.native.append(
            Record("named-preparation", value.revision, "preparation", NS, job)
        )
    value.deliveries["inputs"].append(
        input_row(
            "perfeng-checkout-439-keycloak-db",
            "Secret",
            "Database",
            stage="preparation",
            source="generated",
        )
    )
    return value
