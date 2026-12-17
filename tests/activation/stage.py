"""Exercise the CLI against a verified multi-stage release and recording destination."""

from base64 import urlsafe_b64encode
from copy import deepcopy
from datetime import UTC, datetime
from hashlib import sha256
from importlib import resources
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

import jwt
import pytest

from handoff.cli import main
from handoff.models import Record
from handoff.trust import resolve_approval
from checkout_fixtures import graph, release

SERVER = "perfeng-s3-server-auth-v3"
CA = "external-database-ca"
OPTIONAL = "optional-audit"
GATE = "issued-ca"
FUTURE = "future-worker"
LATER = "later-required"
REQUIRED = (SERVER, CA, GATE)
ROLES = ("Storage and Operations", "Database", "Identity")
ACCEPT = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
CANARY = "private-value-never-in-a-verdict"
CLUSTER = "/api/v1/namespaces/kube-system"


def input_row(name, kind, role, **extra):
    return dict(
        name=name,
        kind=kind,
        namespace="perf-platform",
        role=role,
        procedure="Ask the owner to deliver and privately verify this input",
        **extra,
    )


def consumer(name, stage, sources, revision):
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name},
        "spec": {
            "containers": [
                {
                    "name": "worker",
                    "image": "example.invalid/worker@sha256:" + "a" * 64,
                    "envFrom": [{kind: config} for kind, config in sources],
                }
            ]
        },
    }
    return Record(stage, revision, stage, "perf-platform", pod)


def staged_release():
    value = release()
    value.selection["stages"] = [
        "root",
        "foundations",
        "preparation",
        "workloads",
        "run",
    ]
    app = value.applications.pop()
    child = value.graph.pop(0)
    value.graph.clear()
    for stage in ("foundations", "preparation", "run"):
        doc = deepcopy(child.manifest)
        doc["metadata"]["name"] = stage
        doc["spec"]["destination"]["namespace"] = "perf-platform"
        value.graph.append(child._replace(manifest=doc))
        value.applications.append(
            {
                **app,
                "name": stage,
                "namespace": "perf-platform",
                "stage": stage,
            }
        )
    producer = {
        "application": "foundations",
        "revision": value.revision,
        "namespace": "perf-platform",
        "kind": "ServiceAccount",
        "name": "issuer",
    }
    value.graph.append(
        Record(
            "foundations",
            value.revision,
            "foundations",
            "perf-platform",
            {
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {"name": "issuer"},
            },
        )
    )
    for name, stage, sources in [
        ("seaweedfs", "foundations", [("secretRef", {"name": SERVER})]),
        (
            "prepare",
            "preparation",
            [
                ("configMapRef", {"name": CA}),
                ("configMapRef", {"name": GATE}),
                ("secretRef", {"name": OPTIONAL, "optional": True}),
                ("secretRef", {"name": LATER, "optional": True}),
            ],
        ),
        (
            "worker",
            "run",
            [
                ("secretRef", {"name": FUTURE}),
                ("secretRef", {"name": LATER}),
            ],
        ),
    ]:
        value.graph.append(consumer(name, stage, sources, value.revision))
    value.deliveries["inputs"].extend(
        [
            input_row(SERVER, "Secret", ROLES[0]),
            input_row(CA, "ConfigMap", ROLES[1]),
            input_row(OPTIONAL, "Secret", ROLES[2]),
            input_row(
                GATE,
                "ConfigMap",
                ROLES[2],
                producer=producer,
                readiness="Issuer reports ready",
            ),
            input_row(FUTURE, "Secret", ROLES[2]),
            input_row(LATER, "Secret", ROLES[2]),
        ]
    )
    value.deliveries["contracts"].append(
        {
            "application": "foundations",
            "revision": value.revision,
            "namespace": "perf-platform",
            "kind": "Secret",
            "name": SERVER,
            "keys": ["s3.json"],
        }
    )
    return value


@pytest.fixture
def checkout(tmp_path, monkeypatch, request):
    # Build and re-derive the full OCI graph and verify signed Operations
    # authority. The synthetic Sigstore proof substitutes only the Cosign process.
    policy = tmp_path / "packages"
    policy.mkdir()
    original = resources.files
    reviewed = original("handoff.registry").joinpath("packages.json").read_bytes()
    for name in ("packages.json", "checkout-packages.json"):
        (policy / name).write_bytes(reviewed)
    monkeypatch.setattr(
        resources,
        "files",
        lambda module: policy if module == "handoff.registry" else original(module),
    )
    inputs = getattr(request, "param", staged_release)()
    descriptor, archive = graph(tmp_path, "stage", inputs=inputs)
    blobs = tmp_path / "layout/blobs/sha256"
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar:
            stream = tar.extractfile(member)
            assert stream is not None
            (blobs / Path(member.name).name).write_bytes(stream.read())
    approval = resolve_approval(tmp_path, descriptor)
    (tmp_path / "approval-membership.json").write_bytes(approval.membership_bytes)
    (tmp_path / "approval.dsse.json").write_bytes(approval.approval_bytes)
    (tmp_path / "receipt.json").write_text(
        json.dumps(
            {"bundle": approval.bundle, "descriptor": approval.descriptor},
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    binary = tmp_path / "cosign-linux-amd64"
    cosign = os.environ.get("PERFENG_TEST_COSIGN")
    if not cosign:
        pytest.skip("pinned Cosign required")
    binary.unlink()
    binary.symlink_to(Path(cosign).resolve())
    return [str(tmp_path), descriptor, "--checkout-enrollment", str(tmp_path)]


class Destination:
    def __init__(self):
        self.cluster_uid = "registered"
        self.calls = []
        self.after_read = None
        self.failures = {}
        self.objects = {
            SERVER: ("secrets", "server-uid"),
            CA: ("configmaps", "ca-uid"),
            GATE: ("configmaps", "issued-uid"),
        }
        self.versions = {name: "9" for name in self.objects}

    def response(self, method, path, accept):
        self.calls.append((method, path, accept))
        name = path.rsplit("/", 1)[-1]
        assert method == "GET"
        assert accept == ACCEPT
        if name in self.failures:
            return self.failures[name]
        if path == CLUSTER:
            meta = {"name": name, "uid": self.cluster_uid, "resourceVersion": "1"}
        elif name not in self.objects:
            return 404, {
                "kind": "Status",
                "reason": "NotFound",
                "details": {"name": name},
            }
        else:
            plural, uid = self.objects[name]
            assert path == f"/api/v1/namespaces/perf-platform/{plural}/{name}"
            meta = {
                "name": name,
                "namespace": "perf-platform",
                "uid": uid,
                "resourceVersion": self.versions[name],
                "annotations": {"hidden": CANARY},
            }
        if self.after_read:
            self.after_read(name)
        return 200, {
            "apiVersion": "meta.k8s.io/v1",
            "kind": "PartialObjectMetadata",
            "metadata": meta,
        }


def recording_processes(monkeypatch, destination):
    original_run = subprocess.run

    def run(argv, **kwargs):
        if argv[0] == "kubectl":
            assert argv[6:11] == ["config", "view", "--minify", "--flatten", "--raw"]
            config = json.loads(Path(argv[2]).read_bytes())
            output = config if argv[12] == "json" else config["clusters"][0]["cluster"]
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps(output).encode()
            )
        if Path(argv[0]).name == "curl":
            assert "--unix-socket" in argv and "--head" not in argv
            status, body = destination.response(
                "GET",
                argv[-1].removeprefix("http://localhost"),
                argv[argv.index("--header") + 1].removeprefix("Accept: "),
            )
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps(body).encode() + f"\n{status}".encode()
            )
        if argv[0] == os.environ.get("PERFENG_TEST_COSIGN"):
            assert argv[1:3] == ["verify-blob-attestation", "--offline"]
            return subprocess.CompletedProcess(argv, 0)
        return original_run(argv, **kwargs)

    def start(argv, **kwargs):
        assert argv[0] == "kubectl"
        assert argv[6] == "--cache-dir" and argv[8] == "proxy"
        assert "--reject-methods" in argv and "--accept-paths" in argv
        return RecordingProxy()

    monkeypatch.setattr(subprocess, "run", run)
    original_popen = subprocess.Popen

    def popen(argv, **kwargs):
        return (
            start(argv, **kwargs)
            if argv[0] == "kubectl"
            else original_popen(argv, **kwargs)
        )

    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(Path, "is_socket", lambda _path: True)


class RecordingProxy:
    def __enter__(self):
        """Simulate a ready local proxy."""
        return self

    def __exit__(self, *exc):
        """Finish a recorded proxy session."""

    def kill(self):
        pass


def kubeconfig(tmp_path, cluster):
    config = tmp_path / "kubeconfig"
    config.write_text(
        json.dumps(
            {
                "apiVersion": "v1",
                "kind": "Config",
                "current-context": "stage-target",
                "clusters": [{"name": "cluster", "cluster": cluster}],
                "users": [{"name": "stage-reader", "user": {"token": "test-token"}}],
                "contexts": [
                    {
                        "name": "stage-target",
                        "context": {"cluster": "cluster", "user": "stage-reader"},
                    }
                ],
            }
        )
    )
    registration = tmp_path / "target.json"
    registration.write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "kubeconfig": str(config),
                "context": "stage-target",
                "kubeSystemUid": "registered",
            }
        )
    )
    return str(registration)


def verdict(command, capsys, stage="preparation", *, status=0):
    assert main([*command, "--stage", stage]) == status
    capture = capsys.readouterr()
    assert CANARY not in capture.out + capture.err
    assert capture.out, capture.err
    report = json.loads(capture.out)
    assert report["eligible"] is (status == 0)
    return {entry["requirement"]["name"]: entry for entry in report["rows"]}


def scope_uri(scope):
    canonical = json.dumps(scope, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    digest = urlsafe_b64encode(sha256(canonical.encode()).digest()).decode().rstrip("=")
    return "ni:///sha-256;" + digest


def enroll_keys(directory, owners):
    keys = [
        {
            **json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key())),
            "kid": row["evidenceJWT"]["iss"],
            "alg": "ES256",
            "use": "sig",
        }
        for row, key in owners
    ]
    (directory / "stage-owner-jwks.json").write_text(json.dumps({"keys": keys}))


def install_claim(directory, row, key, *, scope=None, claims=None):
    name = row["requirementDigest"].split(":")[1]
    path = directory / "evidence" / (name + ".jwt")
    now = int(datetime.now(UTC).timestamp())
    registered = {"iat": now - 1, "exp": now + 3600, **row["evidenceJWT"]}
    if scope is not None:
        registered["sub"] = scope_uri({**row["evidenceScope"], **scope})
    if claims:
        registered.update(claims)
    path.write_text(
        jwt.encode(
            registered,
            key,
            algorithm="ES256",
            headers={"typ": "perfeng-stage-evidence+jwt"},
        )
        + "\n"
    )
    return path
