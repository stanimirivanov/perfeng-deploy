"""Exercise the CLI against a verified multi-stage release and recording destination."""

from base64 import urlsafe_b64encode
from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime
from hashlib import sha256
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

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from acquisition_wire import certificate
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


@pytest.fixture
def enrolled(lab, tmp_path, capsys):
    destination, command = lab
    rows = verdict(command, capsys, status=1)
    keys = [ec.generate_private_key(ec.SECP256R1()) for _ in REQUIRED]
    owners = list(zip((rows[name] for name in REQUIRED), keys, strict=True))
    enroll_keys(tmp_path, owners)
    claims = {
        name: install_claim(tmp_path, row, key)
        for name, (row, key) in zip(REQUIRED, owners, strict=True)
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
    for name, token in claims.items():
        raw = token.read_bytes()
        token.unlink()
        assert verdict(command, capsys, status=1)[name]["status"] == "blocked"
        token.write_bytes(b"invalid")
        assert "invalid" in verdict(command, capsys, status=1)[name]["remediation"]
        token.write_bytes(raw)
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
    install_claim(tmp_path, rows[SERVER], keys[0], scope={"stage": "foundations"})
    assert verdict(command, capsys, "foundations")[SERVER]["status"] == "verified"
    assert {method for method, _, _ in destination.calls} == {"GET"}


@pytest.mark.parametrize(
    "changes",
    [
        {"targetUid": CANARY},
        {"descriptor": CANARY},
        {"stage": "foundations"},
        {"object": {"uid": "foreign", "resourceVersion": "9"}},
        {"object": {"uid": "server-uid", "resourceVersion": "2"}},
        {"consumers": []},
    ],
)
def test_substituted_evidence_scope_refuses(enrolled, capsys, tmp_path, changes):
    _, command, rows, keys, _ = enrolled
    install_claim(tmp_path, rows[SERVER], keys[0], scope=changes)
    assert "scope differs" in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_standard_claim_validity_replaces_the_fixed_age_limit(
    enrolled, capsys, tmp_path
):
    _, command, rows, keys, _ = enrolled
    now = int(datetime.now(UTC).timestamp())
    row, key = rows[SERVER], keys[0]
    assert row["evidenceJWT"]["sub"] == scope_uri(row["evidenceScope"])
    install_claim(tmp_path, row, key, claims={"iat": now - 7200, "exp": now + 120})
    assert verdict(command, capsys)[SERVER]["status"] == "verified"
    for claims, reason in [
        ({"iat": now - 7200, "exp": now}, "expired"),
        ({"iat": now + 300}, "yet valid"),
        ({"nbf": now + 300}, "yet valid"),
        ({"exp": CANARY}, "invalid"),
        ({"exp": float(now + 600)}, "invalid"),
        ({"aud": CANARY}, "audience"),
        ({"iss": CANARY}, "issuer"),
    ]:
        install_claim(tmp_path, row, key, claims=claims)
        assert reason in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_owner_of_a_different_row_cannot_sign(enrolled, capsys, tmp_path):
    _, command, rows, keys, _ = enrolled
    install_claim(tmp_path, rows[CA], keys[0])
    assert "unauthorized" in verdict(command, capsys, status=1)[CA]["remediation"]
    (tmp_path / "stage-owner-jwks.json").unlink()
    assert (
        "enroll the owner" in verdict(command, capsys, status=1)[SERVER]["remediation"]
    )


def test_token_type_and_algorithm_are_fixed(enrolled, capsys):
    _, command, rows, keys, tokens = enrolled
    path = tokens[SERVER]
    claims = jwt.decode(
        path.read_bytes().strip(),
        keys[0].public_key(),
        algorithms=["ES256"],
        audience=rows[SERVER]["evidenceJWT"]["aud"],
    )
    path.write_text(
        jwt.encode(claims, keys[0], algorithm="ES256", headers={"typ": "JWT"})
    )
    assert "token type" in verdict(command, capsys, status=1)[SERVER]["remediation"]
    path.write_text(jwt.encode(claims, None, algorithm="none"))
    assert "invalid" in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_owner_key_is_rechecked_after_observations(enrolled, capsys, tmp_path):
    destination, command, _, _, _ = enrolled

    def withdraw(name):
        if name == GATE:
            (tmp_path / "stage-owner-jwks.json").write_text('{"keys": []}')

    destination.after_read = withdraw
    assert main([*command, "--stage", "preparation"]) == 1
    capture = capsys.readouterr()
    assert "owner enrollment changed" in capture.err and not capture.out


@pytest.mark.parametrize("replace_uid", [False, True])
def test_previous_version_token_cannot_be_replayed(enrolled, capsys, replace_uid):
    destination, command, _, _, _ = enrolled
    assert verdict(command, capsys)[SERVER]["status"] == "verified"
    if replace_uid:
        destination.objects[SERVER] = ("secrets", "replacement-uid")
    else:
        destination.versions[SERVER] = "10"
    assert "scope differs" in verdict(command, capsys, status=1)[SERVER]["remediation"]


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
def test_smallstep_issuer_matches_operator_procedure(enrolled, capsys, tmp_path):
    step = os.environ.get("PERFENG_TEST_STEP")
    if not step:
        pytest.skip("set PERFENG_TEST_STEP to the Smallstep executable")
    _, command, rows, keys, tokens = enrolled
    key_path = tmp_path / "synthetic-owner.jwk"
    key_path.write_text(jwt.algorithms.ECAlgorithm.to_jwk(keys[0]))
    claims = rows[SERVER]["evidenceJWT"]
    now = int(datetime.now(UTC).timestamp())
    with tokens[SERVER].open("wb") as out:
        subprocess.run(
            [
                step,
                "crypto",
                "jwt",
                "sign",
                "--alg",
                "ES256",
                "--key",
                str(key_path),
                "--header",
                "typ=perfeng-stage-evidence+jwt",
                "--iss",
                claims["iss"],
                "--aud",
                claims["aud"],
                "--sub",
                claims["sub"],
                "--iat",
                str(now),
                "--exp",
                str(now + 600),
            ],
            stdin=subprocess.DEVNULL,
            stdout=out,
            check=True,
        )
    assert verdict(command, capsys)[SERVER]["status"] == "verified"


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
        key = ec.generate_private_key(ec.SECP256R1())
        enroll_keys(tmp_path, [(rows[SERVER], key)])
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


@pytest.mark.integration
def test_observer_roles_cover_exactly_the_due_named_reads(lab, capsys):
    destination, command = lab
    preview = command[: command.index("--registration")]
    assert main([*preview, "--stage", "preparation", "--reader-roles"]) == 0
    roles = json.loads(capsys.readouterr().out)
    assert destination.calls == []
    rows = verdict(command, capsys, status=1)
    expected = {
        (r["requirement"]["namespace"], r["requirement"]["kind"], name)
        for name, r in rows.items()
        if r["status"] != "future"
    }
    actual = set()
    for role in roles["items"]:
        assert role["kind"] == "Role"
        for rule in role["rules"]:
            assert rule["verbs"] == ["get"] and rule["apiGroups"] == [""]
            (resource,) = rule["resources"]
            kind = {"secrets": "Secret", "configmaps": "ConfigMap"}[resource]
            actual.update(
                (role["metadata"]["namespace"], kind, name)
                for name in rule["resourceNames"]
            )
    assert actual == expected
