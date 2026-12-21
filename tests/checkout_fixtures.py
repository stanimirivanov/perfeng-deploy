"""Shared retained checkout inputs for installer and disposable rehearsals."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from importlib import resources
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from acquisition_wire import certificate, fixture_transport, local_registry, bearer
from handoff.cli import main
from handoff.delivery import provenance_predicate
from handoff.models import Record, ReleaseInputs
from handoff.oci_release import build_layout, verified_index
from handoff.trust import resolve_approval


REPO = Path(__file__).resolve().parents[1]
CHECKOUT_MANIFESTS = REPO / "qualification/checkout-hold/manifests"
CHECKOUT_ARGO_PATCHES = REPO / "qualification/checkout-hold/argo-merge-patches"


def project_for(root):
    spec = root["spec"]
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "AppProject",
        "metadata": {"name": spec["project"], "namespace": "argocd"},
        "spec": {
            "sourceRepos": [spec["source"]["repoURL"]],
            "destinations": [spec["destination"]],
            "clusterResourceWhitelist": [{"group": "", "kind": "Namespace"}],
            "namespaceResourceWhitelist": [
                {"group": "argoproj.io", "kind": "Application"}
            ],
        },
    }


def native_owner(uid):
    return {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "name": "checkout-root-creator",
        "uid": uid,
    }


def signed(key, kind, value):
    body = json.dumps(value).encode()
    message = b"DSSEv1 %d %s %d %s" % (len(kind), kind.encode(), len(body), body)
    return json.dumps(
        {
            "payloadType": kind,
            "payload": base64.b64encode(body).decode(),
            "signatures": [{"sig": base64.b64encode(key.sign(message)).decode()}],
        }
    ).encode()


def application(name):
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {"name": name, "namespace": "argocd"},
        "spec": {
            "project": "workload",
            "source": {"repoURL": "https://example.test/a.git"},
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": "work",
            },
        },
    }


def release():
    revision = "a" * 40
    root = application("root")
    child = application("service")
    resource = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "sentinel"},
    }
    return ReleaseInputs(
        root,
        {
            "enrollmentProject": "workload",
            "target": {"kubeVersion": "1.35.0", "apiVersions": ["v1"]},
            "stages": ["root", "workloads"],
            "runtimeTemplates": {
                "deployment": "control-plane",
                "namespaceEnv": "NAMESPACE",
                "volume": "registry",
                "pathPrefix": "jobs/",
            },
        },
        {"inputs": [], "contracts": []},
        revision,
        [
            Record("root", revision, "root", "work", child),
            Record("service", revision, "workloads", "work", resource),
        ],
        [],
        [
            dict(
                name=name,
                namespace="work",
                stage=stage,
                source="charts/demo",
                repository="https://example.test/a.git",
                revision=revision,
            )
            for name, stage in [("root", "root"), ("service", "workloads")]
        ],
    )


def foundation_release():
    name = "perfeng-checkout-439-seaweedfs"
    selected = release()
    selected.graph[0].manifest["metadata"]["name"] = name
    selected.graph[1] = selected.graph[1]._replace(application=name)
    selected.applications[1]["name"] = name
    return selected


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def member(data, media):
    return {"size": len(data), "digest": digest(data), "mediaType": media}


FIXTURE = Path(__file__).parent / "fixtures/operations-provenance"


def commit_approval(repo, project, descriptor, evidence, *, installer=None):
    """Create the isolated approval commit used by disposable test enrollments."""
    repo.mkdir()
    git = [
        "git",
        "-C",
        repo,
        "-c",
        "user.name=Disposable Operations",
        "-c",
        "user.email=lab@example.invalid",
    ]
    git_env = {
        "PATH": os.defpath,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    subprocess.run([*git, "init", "-q", "--template="], check=True, env=git_env)
    file = repo / f"projects/{project}/approvals/sha256/{descriptor[7:]}.dsse.json"
    file.parent.mkdir(parents=True)
    file.write_bytes(evidence)
    if installer is not None:
        file.with_name(descriptor[7:] + ".installer.json").write_bytes(
            installer(descriptor) if callable(installer) else installer
        )
    subprocess.run([*git, "add", "."], check=True, env=git_env)
    subprocess.run([*git, "commit", "-qm", "approval"], check=True, env=git_env)
    return subprocess.check_output(
        [*git, "rev-parse", "HEAD"], text=True, env=git_env
    ).strip()


def enroll(path, ref, proof, *, installer=None, fixture=None, **policy_changes):
    key = Ed25519PrivateKey.generate()
    policykey = base64.b64encode(key.public_key().public_bytes_raw()).decode()
    package, d = ref.split("@")
    (path / "enrollment.json").write_text(
        json.dumps(
            dict(
                project="perfeng",
                package=package,
                minimumVersion=1,
                operationsKey=policykey,
            )
        )
    )
    now = datetime.now(UTC) - timedelta(seconds=2)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    commit = commit_approval(
        path / "approvals",
        "perfeng",
        d,
        signed(
            key,
            "application/vnd.perfeng.approval.v1+json",
            dict(project="perfeng", descriptor=ref, bundle=proof, approvedAt=stamp),
        ),
        installer=installer,
    )
    policy = dict(
        project="perfeng",
        version=1,
        issuedAt=stamp,
        expiresAt=(now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        approvalCommit=commit,
        issuer="https://issuer.example",
        signer="builder@perfeng.invalid" if fixture else "workflow",
        trustedRootDigest=digest(
            (fixture / "trusted-root.json").read_bytes() if fixture else b"{}"
        ),
        deniedReleases=[],
        deniedSigners=[],
    )
    policy.update(policy_changes or {})
    (path / "policy.dsse.json").write_bytes(
        signed(key, "application/vnd.perfeng.policy.v1+json", policy)
    )
    expired = {**policy, "expiresAt": stamp}
    (path / "expired-policy.dsse.json").write_bytes(
        signed(key, "application/vnd.perfeng.policy.v1+json", expired)
    )
    (path / "trusted-root.json").write_bytes(
        (fixture / "trusted-root.json").read_bytes() if fixture else b"{}"
    )
    (path / "cosign-linux-amd64").write_bytes(b"unexpected binary")


def evidence(layout, index, package, d, failure):
    predicate = provenance_predicate(index, "workflow")
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{"name": package, "digest": {"sha256": d[7:]}}],
        "predicate": predicate,
    }
    if failure == "materials":
        predicate["buildDefinition"]["resolvedDependencies"].clear()
    if failure == "subject":
        statement["subject"][0]["digest"]["sha256"] = "0" * 64
    envelope = {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
    }
    bundle = json.dumps(
        dict(
            dsseEnvelope=envelope,
            verificationMaterial={
                "tlogEntries": [
                    {"inclusionProof": {"checkpoint": {"envelope": "synthetic"}}}
                ]
            },
        )
    ).encode()
    if failure in ("real", "forged", "installer"):
        bundle = (proof_directory(failure) / "provenance.json").read_bytes()
        if failure == "forged":
            bad = json.loads(bundle)
            bad["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(
                b"forged"
            ).decode()
            bundle = json.dumps(bad).encode()
    oci = "application/vnd.oci."
    sig = "application/vnd.dev.sigstore.bundle.v0.3+json"
    p = json.dumps(
        dict(
            schemaVersion=2,
            mediaType=oci + "image.manifest.v1+json",
            artifactType=sig,
            config=member(b"{}", oci + "empty.v1+json"),
            layers=[member(bundle, sig)],
            subject=member(
                (layout / "descriptor.json").read_bytes(),
                oci + "image.manifest.v1+json",
            ),
        )
    ).encode()
    return bundle, p


def proof_directory(case):
    return FIXTURE.with_name("installer-provenance") if case == "installer" else FIXTURE


def graph(path, failure, *, inputs=None, policy_changes=None, installer=None):
    if inputs is None:
        inputs = release()
    inputs.selection["enrollmentProject"] = "perfeng-checkout-439"
    layout = path / "layout"
    d = build_layout(inputs, layout)
    index = verified_index(layout, d)
    package = "ghcr.io/stanimirivanov/registry-qualification-a-retained/releases"
    if failure in ("real", "forged"):
        package = "ghcr.io/stanimirivanov/registry-qualification-a/releases"
    if failure == "installer":
        package = "ghcr.io/stanimirivanov/perfeng-deploy/releases"
    bundle, p = evidence(layout, index, package, d, failure)
    files = {f.name: f.read_bytes() for f in (layout / "blobs/sha256").iterdir()}
    files.update({digest(bundle)[7:]: bundle, digest(p)[7:]: p})
    approved = d
    if failure == "substitute":
        approved = "sha256:" + "0" * 64
    enroll(
        path,
        package + "@" + approved,
        package + "@" + digest(p),
        fixture=proof_directory(failure)
        if failure in ("real", "forged", "installer")
        else None,
        installer=installer,
        **(policy_changes or {}),
    )
    if failure == "missing":
        del files[digest(bundle)[7:]]
    if failure == "extra":
        files[digest(b"x")[7:]] = b"x"
    if failure == "corrupt":
        files[d[7:]] += b" "
    archive = io.BytesIO()
    for name, data in files.items():
        info = tarfile.TarInfo("blobs/sha256/" + name)
        info.mode, info.size = 0o400, len(data)
        archive.write(
            info.tobuf(format=tarfile.USTAR_FORMAT) + data + bytes(-len(data) % 512)
        )
    archive.write(bytes(1024))
    return approved, archive.getvalue()


def installer_checkout(tmp_path, monkeypatch, cosign, installer):
    case = "installer"
    original = resources.files
    from installer.reader import installation_release

    with monkeypatch.context() as build:
        use_checkout_packages(proof_directory(case), build)
        d, archive = graph(
            tmp_path, case, inputs=installation_release(), installer=installer
        )
    binary = tmp_path / "cosign-linux-amd64"
    binary.unlink()
    binary.symlink_to(Path(cosign).resolve())
    packages = json.loads(
        original("handoff.registry").joinpath("checkout-packages.json").read_bytes()
    )
    assert packages == json.loads(
        (proof_directory(case) / "packages.json").read_bytes()
    )
    return d, checkout_endpoints(tmp_path, d, archive, packages, case), packages


def fixture_checkout(tmp_path, monkeypatch, case, cosign=None, *, installer=None):
    cosign = cosign or os.environ.get("PERFENG_TEST_COSIGN")
    if not cosign:
        pytest.skip("pinned Cosign required")
    original = resources.files
    policy_changes = {
        "wrong-signer": {"signer": "unexpected-builder@perfeng.invalid"},
        "wrong-issuer": {"issuer": "https://unexpected-issuer.invalid"},
    }.get(case)
    if case == "installer":
        return installer_checkout(tmp_path, monkeypatch, cosign, installer)
    # Rebuild the signed bytes using their historical package names.
    with monkeypatch.context() as build:
        build.setattr(
            resources,
            "files",
            lambda module: (
                FIXTURE if module == "handoff.registry" else original(module)
            ),
        )
        d, archive = graph(
            tmp_path,
            "forged" if case == "forged" else "real",
            policy_changes=policy_changes,
            installer=installer,
        )
    (tmp_path / "cosign-linux-amd64").unlink()
    (tmp_path / "cosign-linux-amd64").symlink_to(Path(cosign).resolve())
    if case == "wrong-trusted-root":
        # A real public root is insufficient when the Operations policy binds another root.
        (tmp_path / "trusted-root.json").write_bytes(
            (REPO / "qualification/checkout-signing/trusted-root.json").read_bytes()
        )

    policies = tmp_path / "policies"
    policies.mkdir()
    public = (FIXTURE / "packages.json").read_bytes()
    private = original("handoff.registry").joinpath("packages.json").read_bytes()
    packages = json.loads(public)
    assert set(packages.values()).isdisjoint(json.loads(private).values())
    (policies / "checkout-packages.json").write_bytes(public)
    (policies / "packages.json").write_bytes(private)
    use_checkout_packages(policies, monkeypatch)

    objects = checkout_endpoints(tmp_path, d, archive, packages, case)
    return d, objects, packages


def use_checkout_packages(policies, monkeypatch):
    """Use the signed fixture's historical package names in each process."""
    original = resources.files
    monkeypatch.setattr(
        resources,
        "files",
        lambda module: policies if module == "handoff.registry" else original(module),
    )


def checkout_endpoints(tmp_path, d, archive, packages, case):
    proof = resolve_approval(tmp_path, d).bundle.split("@")[1]
    index = json.loads((tmp_path / "layout/index.json").read_bytes())
    manifests = {entry["digest"]: packages["argo"] for entry in index["manifests"]}
    assert d in manifests
    manifests.update({d: packages["releases"], proof: packages["releases"]})
    objects = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:

        def content(digest):
            return tar.extractfile("blobs/sha256/" + digest[7:]).read()

        for digest, package in manifests.items():
            base = f"https://ghcr.io/v2/{package}"
            raw = content(digest)
            objects[f"{base}/manifests/{digest}"] = raw
            manifest = json.loads(raw)
            for blob in [manifest["config"], *manifest["layers"]]:
                objects[f"{base}/blobs/{blob['digest']}"] = content(blob["digest"])

    if case in {"wrong-package", "wrong-endpoint"}:
        child = next(
            digest for digest, pkg in manifests.items() if pkg == packages["argo"]
        )
        path = f"https://ghcr.io/v2/{packages['argo']}/manifests/{child}"
        misplaced = (
            path.replace(packages["argo"], packages["releases"])
            if case == "wrong-package"
            else path.replace("/manifests/", "/blobs/")
        )
        objects[misplaced] = objects.pop(path)
    return objects


def register_target(tmp_path, monkeypatch, on_read):
    registration = tmp_path / "registration.json"
    config = tmp_path / "kubeconfig"
    config.touch()
    registration.write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "kubeconfig": str(config),
                "context": "checkout",
                "kubeSystemUid": "registered",
            }
        )
    )
    calls = []
    resources = {}
    original = subprocess.run

    def observe(args, **kwargs):
        if args[0] != "kubectl":
            return original(args, **kwargs)
        assert args[1:7] == [
            "--kubeconfig",
            str(config),
            "--context",
            "checkout",
            "--request-timeout=8s",
            "get",
        ]
        name = args[8]
        calls.append(name)
        on_read()
        uid = (
            b'{"kind":"Namespace","metadata":{"name":"kube-system","uid":"registered"}}'
        )
        return subprocess.CompletedProcess(
            args, 0, stdout=uid if name == "kube-system" else resources.get(name, b"")
        )

    monkeypatch.setattr(subprocess, "run", observe)
    return registration, calls, resources


@contextmanager
def checkout_registry(tmp_path, monkeypatch, case="real", *, cosign=None, change=None):
    with observed_registry(
        tmp_path, monkeypatch, case, cosign=cosign, change=change
    ) as result:
        yield result[:3]


@contextmanager
def observed_registry(
    tmp_path, monkeypatch, case="real", *, change=None, **fixture_options
):
    """Expose HTTP methods separately from sensitive request details."""
    methods = []
    d, objects, packages = fixture_checkout(
        tmp_path, monkeypatch, case, **fixture_options
    )

    def anonymous(request, reply):
        if request.target.startswith("/token?"):
            assert request.auth is None
            scope = parse_qs(urlsplit(request.target).query)["scope"][0]
            package = scope.split(":")[1]
            assert (
                scope == f"repository:{package}:pull" and package in packages.values()
            )
            reply.status = 200
            reply.data = json.dumps({"token": bearer(package)[7:]}).encode()
            if case == "expired-during-pull":
                (tmp_path / "policy.dsse.json").write_bytes(
                    (tmp_path / "expired-policy.dsse.json").read_bytes()
                )

        if change:
            change(request, reply)

    with local_registry(
        SimpleNamespace(objects=objects),
        certificate(tmp_path),
        change=anonymous,
        methods=methods,
    ) as (port, pem, _):
        yield d, port, pem, methods


def acquire_fixture_checkout(tmp_path, monkeypatch, case="real", *, cosign=None):
    output = tmp_path / "received"
    with (
        checkout_registry(tmp_path, monkeypatch, case, cosign=cosign) as (
            d,
            port,
            pem,
        ),
        fixture_transport(port, pem),
    ):
        status = main(
            ["acquire-approved", str(tmp_path), d, str(output), "--anonymous"]
        )
    return status, output, d
