"""Exercise the CLI against a verified multi-stage release and recording destination."""

from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
import io
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tarfile
from threading import Thread

import pytest

from acquisition_wire import certificate
from handoff.cli import main
from handoff.models import Record
from handoff.trust import resolve_approval
import test_delivery
from test_oci_publication import release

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
def checkout(tmp_path, monkeypatch):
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
    monkeypatch.setattr(test_delivery, "release", staged_release)
    descriptor, archive = test_delivery.graph(tmp_path, "stage")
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
            cluster = json.loads(Path(argv[2]).read_bytes())["clusters"][0]["cluster"]
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps(cluster).encode()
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


@pytest.fixture
def lab(tmp_path, monkeypatch, checkout):
    destination = Destination()
    recording_processes(monkeypatch, destination)
    registration = kubeconfig(
        tmp_path,
        {"server": "https://unused.invalid", "certificate-authority-data": "test-ca"},
    )
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    return destination, [
        "verify-stage",
        *checkout,
        "--registration",
        registration,
        "--evidence",
        str(evidence),
    ]


def verdict(command, capsys, stage="preparation", *, status=0):
    assert main([*command, "--stage", stage]) == status
    capture = capsys.readouterr()
    assert CANARY not in capture.out + capture.err
    assert capture.out, capture.err
    report = json.loads(capture.out)
    assert report["eligible"] is (status == 0)
    return {entry["requirement"]["name"]: entry for entry in report["rows"]}


def sign(path, key):
    sig = path.with_suffix(".json.sig")
    sig.unlink(missing_ok=True)
    subprocess.run(
        [
            "ssh-keygen",
            "-Y",
            "sign",
            "-f",
            key,
            "-n",
            "perfeng-stage-evidence-v1",
            path,
        ],
        check=True,
        capture_output=True,
    )
    return sig


def owner_key(directory, name):
    key = directory / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True
    )
    return key


def install_claim(directory, row, key, *, delta=0, **changes):
    name = row["requirementDigest"].split(":")[1]
    path = directory / "evidence" / (name + ".json")
    stamp = datetime.now(UTC) + timedelta(seconds=delta)
    claim = {
        **row["evidenceScope"],
        "observedAt": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        **changes,
    }
    path.write_text(json.dumps(claim))
    return path, sign(path, key)


@pytest.fixture
def enrolled(lab, tmp_path, capsys):
    destination, command = lab
    rows = verdict(command, capsys, status=1)
    keys = [
        owner_key(tmp_path, role)
        for role in ("storage-key", "database-key", "identity-key")
    ]
    enroll = tmp_path / "stage-allowed-signers"
    enroll.write_text(
        "".join(
            rows[name]["ownerPrincipal"]
            + ' namespaces="perfeng-stage-evidence-v1" '
            + key.with_suffix(".pub").read_text()
            for name, key in zip(REQUIRED, keys, strict=True)
        )
    )
    claims = {
        name: install_claim(tmp_path, rows[name], key)
        for name, key in zip(REQUIRED, keys, strict=True)
    }
    return destination, command, rows, keys, claims


def test_each_due_row_requires_current_owner_evidence(enrolled, capsys):
    destination, command, _, _, claims = enrolled
    rows = verdict(command, capsys)
    assert {name: row["status"] for name, row in rows.items()} == {
        SERVER: "verified",
        CA: "verified",
        GATE: "verified",
        OPTIONAL: "optional-absent",
        FUTURE: "future",
        LATER: "optional-absent",
    }
    assert rows[SERVER]["requirement"]["deadline"] == "foundations"
    assert rows[SERVER]["requirement"]["keys"] == ["s3.json"]
    assert rows[GATE]["requirement"]["producer"]["name"] == "issuer"
    for name, (_, sig) in claims.items():
        raw = sig.read_bytes()
        sig.unlink()
        assert verdict(command, capsys, status=1)[name]["status"] == "blocked"
        sig.write_bytes(
            raw + b"bad"
        )  # Modify the signature without changing the claim.
        # OpenSSH may tolerate trailing text after a valid armored signature.
        sig.write_bytes(b"invalid")
        assert "signature" in verdict(command, capsys, status=1)[name]["remediation"]
        sig.write_bytes(raw)
    assert all(call[0] == "GET" for call in destination.calls)
    assert not any(path.endswith("/" + FUTURE) for _, path, _ in destination.calls)


def test_new_01_corrects_omitted_server_input_without_writes(
    enrolled, capsys, tmp_path
):
    destination, command, rows, keys, _ = enrolled
    server = destination.objects.pop(SERVER)
    blocked = verdict(command, capsys, "foundations", status=1)
    assert blocked[SERVER]["requirement"]["consumers"][0]["name"] == "seaweedfs"
    assert blocked[SERVER]["status"] == "blocked"
    assert "required object absent" in blocked[SERVER]["remediation"]
    destination.objects[SERVER] = server
    assert (
        "scope differs"
        in verdict(command, capsys, "foundations", status=1)[SERVER]["remediation"]
    )
    rows[SERVER]["evidenceScope"]["stage"] = "foundations"
    install_claim(tmp_path, rows[SERVER], keys[0])
    assert verdict(command, capsys, "foundations")[SERVER]["status"] == "verified"
    assert {method for method, _, _ in destination.calls} == {"GET"}


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"delta": -1000}, "stale"),
        ({"delta": 300}, "future-dated"),
        ({"targetUid": CANARY}, "scope differs"),
        ({"descriptor": CANARY}, "scope differs"),
        ({"object": {"uid": "foreign", "resourceVersion": "9"}}, "scope differs"),
        ({"object": {"uid": "server-uid", "resourceVersion": "2"}}, "scope differs"),
        ({"consumers": []}, "scope differs"),
        ({"schemaVersion": True}, "scope differs"),
        ({"observedAt": CANARY}, "valid UTC"),
        ({"observedAt": None}, "UTC observation"),
    ],
)
def test_changed_or_stale_claim_refuses(enrolled, capsys, tmp_path, changes, message):
    _, command, rows, keys, _ = enrolled
    install_claim(tmp_path, rows[SERVER], keys[0], **changes)
    assert message in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_owner_of_a_different_row_cannot_sign(enrolled, capsys, tmp_path):
    _, command, rows, keys, _ = enrolled
    install_claim(tmp_path, rows[CA], keys[0])
    assert "unauthorized" in verdict(command, capsys, status=1)[CA]["remediation"]
    (tmp_path / "stage-allowed-signers").unlink()
    assert (
        "enroll the owner" in verdict(command, capsys, status=1)[SERVER]["remediation"]
    )


def test_changes_during_verification_invalidate_the_verdict(enrolled, capsys):
    destination, command, _, _, _ = enrolled

    def advance(name):
        if name == GATE:
            destination.versions[SERVER] = "10"

    destination.after_read = advance
    assert (
        "version changed" in verdict(command, capsys, status=1)[SERVER]["remediation"]
    )


def test_root_reads_no_namespace_dependent_rows_and_unknown_or_foreign_targets_refuse(
    lab, capsys
):
    destination, command = lab
    rows = verdict(command, capsys, "root")
    assert set(row["status"] for row in rows.values()) == {"future"}
    assert [path for _, path, _ in destination.calls] == [CLUSTER, CLUSTER]
    assert main([*command, "--stage", CANARY]) == 1
    assert capsys.readouterr().err.endswith(
        "select a stage from the approved release\n"
    )
    destination.cluster_uid = "other-cluster"
    assert main([*command, "--stage", "preparation"]) == 1
    capture = capsys.readouterr()
    assert "differs from registered UID" in capture.err and not capture.out


def test_future_required_consumer_becomes_due(enrolled, capsys):
    _, command, _, _, _ = enrolled
    rows = verdict(command, capsys, "run", status=1)
    for name in (LATER, FUTURE):
        assert "required object absent" in rows[name]["remediation"]


@pytest.mark.parametrize(
    ("status", "reply", "message"),
    [
        (200, {"kind": "Secret", "data": {"s3.json": CANARY}}, "metadata-only"),
        (406, {}, "metadata read refused"),
        (404, {"kind": "Status", "reason": "NotFound"}, "metadata read refused"),
        (
            200,
            {
                "apiVersion": "meta.k8s.io/v1",
                "kind": "PartialObjectMetadata",
                "metadata": {"name": SERVER, "namespace": "wrong"},
            },
            "identity changed",
        ),
        (
            200,
            {
                "apiVersion": "meta.k8s.io/v1",
                "kind": "PartialObjectMetadata",
                "metadata": {"name": SERVER, "namespace": "perf-platform"},
            },
            "lacks a current UID",
        ),
    ],
)
def test_observation_failures_have_value_free_refusals(
    lab, capsys, status, reply, message
):
    destination, command = lab
    destination.failures[SERVER] = (status, reply)
    assert message in verdict(command, capsys, status=1)[SERVER]["remediation"]


@contextmanager
def recording_https_api(directory, destination):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, result = destination.response(
                "GET", self.path, self.headers["Accept"]
            )
            body = json.dumps(result).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def refuse_mutation(self):
            destination.calls.append((self.command, self.path, None))
            self.send_error(405)

        do_POST = do_PUT = do_PATCH = do_DELETE = refuse_mutation

        def log_message(self, *_):
            pass

    pem = certificate(directory, names="IP:127.0.0.1")
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(pem)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield {
                "server": f"https://127.0.0.1:{server.server_port}",
                "certificate-authority": str(pem),
            }
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.integration
def test_metadata_transport_uses_only_named_gets(
    tmp_path, checkout, monkeypatch, capsys
):
    if not shutil.which("kubectl"):
        pytest.skip("pinned kubectl required")
    # Keep the actual kubectl proxy and curl processes. Stub synthetic Cosign only.
    original = subprocess.run

    def run(argv, **kwargs):
        if argv[0] == os.environ.get("PERFENG_TEST_COSIGN"):
            return subprocess.CompletedProcess(argv, 0)
        return original(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    destination = Destination()
    server = destination.objects.pop(SERVER)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    with recording_https_api(tmp_path, destination) as cluster:
        registration = kubeconfig(tmp_path, cluster)
        command = [
            "verify-stage",
            *checkout,
            "--registration",
            registration,
            "--evidence",
            str(evidence),
        ]
        rows = verdict(command, capsys, "foundations", status=1)
        assert "required object absent" in rows[SERVER]["remediation"]
        destination.objects[SERVER] = server
        rows = verdict(command, capsys, "foundations", status=1)
        assert "owner evidence unavailable" in rows[SERVER]["remediation"]
        key = owner_key(tmp_path, "storage-key")
        (tmp_path / "stage-allowed-signers").write_text(
            rows[SERVER]["ownerPrincipal"] + " " + key.with_suffix(".pub").read_text()
        )
        install_claim(tmp_path, rows[SERVER], key)
        assert verdict(command, capsys, "foundations")[SERVER]["status"] == "verified"
    row = ("GET", f"/api/v1/namespaces/perf-platform/secrets/{SERVER}", ACCEPT)
    cluster = ("GET", CLUSTER, ACCEPT)
    assert destination.calls == [cluster, row, cluster] * 2 + [
        cluster,
        row,
        row,
        cluster,
    ]
