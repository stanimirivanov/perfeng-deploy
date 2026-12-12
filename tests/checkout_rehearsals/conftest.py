"""Opt-in, input and kind ownership preflight for disposable checkout rehearsals."""

from base64 import b64decode
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
from urllib.parse import urlsplit

import pytest
import yaml

from checkout_fixtures import CHECKOUT_ARGO_PATCHES, CHECKOUT_MANIFESTS, FIXTURE
from handoff.canonical_json import encode


@dataclass(frozen=True)
class KindTarget:
    """The selected kind target and a private copy of its verified kubeconfig."""

    name: str
    kubeconfig: Path
    kubectl: str

    @property
    def context(self):
        return f"kind-{self.name}"

    @property
    def node(self):
        return f"{self.name}-control-plane"

    def command(self, *args, config=None):
        return [
            self.kubectl,
            "--kubeconfig",
            config or self.kubeconfig,
            "--context",
            self.context,
            *args,
        ]

    def run(self, *args, config=None, data=None, check=True, timeout=30):
        return subprocess.run(
            self.command(*args, config=config),
            input=data,
            check=check,
            capture_output=True,
            timeout=timeout,
        )

    def obj(self, *args, config=None):
        return json.loads(self.run(*args, "-o", "json", config=config).stdout)

    def actor_config(self, directory, actor, *, duration, namespace="argocd"):
        token = (
            self.run(
                "-n", namespace, "create", "token", actor, f"--duration={duration}"
            )
            .stdout.decode()
            .strip()
        )
        config = self.obj("config", "view", "--raw", "--minify")
        config["users"][0]["user"] = {"token": token}
        path = directory / f"{actor}.kubeconfig"
        with os.fdopen(
            os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "wb"
        ) as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(encode(config))
        return path

    @staticmethod
    def argocd_environment(token):
        env = os.environ.copy()
        for key in ("ARGOCD_OPTS", "ARGOCD_SERVER", "KUBECONFIG"):
            env.pop(key, None)
        env["ARGOCD_AUTH_TOKEN"] = token
        return env

    def preflight_read(self, *args, failure):
        return probe(
            self.command("--request-timeout=8s", "get", *args),
            os.environ.copy(),
            failure,
        )

    def cluster_uid(self):
        failure = (
            "could not verify the kube-system namespace on the disposable kind target"
        )
        raw = self.preflight_read(
            "namespace", "kube-system", "-o", "json", failure=failure
        )
        try:
            namespace = json.loads(raw)
            uid = namespace["metadata"]["uid"]
            if (
                namespace["kind"] != "Namespace"
                or namespace["metadata"]["name"] != "kube-system"
                or not isinstance(uid, str)
                or not uid
            ):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            pytest.fail(failure, pytrace=False)
        return uid


@dataclass(frozen=True)
class Tools:
    """Local executables and the Docker engine chosen for kind and audit reads."""

    kind: str
    docker: str
    kubectl: str
    argocd: str
    cosign: Path
    docker_env: dict


@dataclass(frozen=True)
class SyncLab:
    """Root-sync target and retained release inputs."""

    target: KindTarget
    retained: Path
    trusted_root: Path
    tools: Tools


def required_directory(path, label):
    if not path.is_dir() or not os.access(path, os.R_OK | os.X_OK):
        pytest.fail(f"missing or unreadable {label}", pytrace=False)
    return path


def required_file(path, label):
    try:
        available = path.is_file() and os.access(path, os.R_OK) and path.stat().st_size
    except OSError:
        available = False
    if not available:
        pytest.fail(f"missing or unreadable {label}", pytrace=False)
    return path


def setting(name):
    value = os.environ.get(name)
    if not value:
        pytest.fail(f"missing {name}", pytrace=False)
    return Path(value).absolute()


def lab_directory(name):
    if not os.environ.get(name):
        pytest.skip(f"set {name} to opt in to a disposable kind lab")
    return required_directory(setting(name), name)


def cluster_name(setting_name, default):
    name = os.environ.get(setting_name, default)
    if not re.fullmatch(r"perfeng-[a-z0-9]+(?:-[a-z0-9]+)*-disposable", name):
        pytest.fail(
            f"{setting_name} must name a perfeng disposable kind cluster", pytrace=False
        )
    return name


def required_tool(name):
    found = shutil.which(name)
    if found is None:
        pytest.fail(f"required tool is unavailable: {name}", pytrace=False)
    return str(Path(found).absolute())


def probe(command, env, failure):
    try:
        return subprocess.check_output(
            command,
            env=env,
            stdin=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        pass
    pytest.fail(failure, pytrace=False)


def local_docker_environment(docker):
    failure = "qualification requires a local Docker Unix socket"
    env = os.environ.copy()
    host = env.get("DOCKER_HOST")
    if env.get("DOCKER_CONTEXT") or not host:
        host = (
            probe(
                [
                    docker,
                    "context",
                    "inspect",
                    "--format",
                    "{{.Endpoints.docker.Host}}",
                ],
                env,
                failure,
            )
            .decode(errors="replace")
            .strip()
        )
    if not re.fullmatch(r"unix:///[^\s]+", host):
        pytest.fail(failure, pytrace=False)
    env.pop("DOCKER_CONTEXT", None)
    env["DOCKER_HOST"] = host
    env["KIND_EXPERIMENTAL_PROVIDER"] = "docker"
    return env


@pytest.fixture(scope="module")
def rehearsal_environment():
    """Keep rehearsal environment changes scoped to the live module."""
    with pytest.MonkeyPatch.context() as environment:
        yield environment


def pin_kubectl(directory, executable, environment):
    bin_dir = directory / "bin"
    bin_dir.mkdir(mode=0o700)
    kubectl = bin_dir / "kubectl"
    kubectl.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        'os.environ["KUBERC"] = "off"\n'
        f"os.execv({executable!r}, [{executable!r}, *sys.argv[1:]])\n"
    )
    kubectl.chmod(0o700)
    # Handoff's readers use their own subprocess environment with PATH but
    # without KUBERC. Pin the setting at the executable boundary too.
    environment.setenv("PATH", str(bin_dir), prepend=os.pathsep)
    return str(kubectl)


def rehearsal_tools(directory, environment, *, needs_argo=True):
    search_path = os.environ.get("PATH", os.defpath)
    environment.setenv(
        "PATH",
        os.pathsep.join(
            str(Path(entry).absolute()) for entry in search_path.split(os.pathsep)
        ),
    )
    environment.setenv("KUBERC", "off")
    cosign = required_file(setting("PERFENG_TEST_COSIGN"), "PERFENG_TEST_COSIGN")
    if not os.access(cosign, os.X_OK):
        pytest.fail("PERFENG_TEST_COSIGN must be executable", pytrace=False)
    required_tool("git")
    kind, docker = required_tool("kind"), required_tool("docker")
    kubectl = required_tool("kubectl")
    argocd = required_tool("argocd") if needs_argo else ""
    return Tools(
        kind,
        docker,
        pin_kubectl(directory, kubectl, environment),
        argocd,
        cosign.resolve(),
        local_docker_environment(docker),
    )


def parse_config(raw):
    config = yaml.safe_load(raw)
    if not isinstance(config, dict):
        raise ValueError
    if config.get("preferences") == {}:
        del config["preferences"]
    return config


def native_connection(config, expected_context):
    (cluster,) = config["clusters"]
    (context,) = config["contexts"]
    (user,) = config["users"]
    if (
        config["apiVersion"] != "v1"
        or config["kind"] != "Config"
        or config["current-context"] != expected_context
        or any(item["name"] != expected_context for item in (cluster, context, user))
        or context["context"] != {"cluster": expected_context, "user": expected_context}
    ):
        raise ValueError
    connection = cluster["cluster"]
    if set(connection) != {"server", "certificate-authority-data"}:
        raise ValueError
    server = urlsplit(connection["server"])
    if (
        server.scheme != "https"
        or server.hostname != "127.0.0.1"
        or not server.port
        or connection["server"] != f"https://127.0.0.1:{server.port}"
    ):
        raise ValueError
    credentials = user["user"]
    if set(credentials) != {"client-certificate-data", "client-key-data"}:
        raise ValueError
    if not all(
        b64decode(value, validate=True)
        for value in (connection["certificate-authority-data"], *credentials.values())
    ):
        raise ValueError
    return connection["server"]


def validated_target(source, name, tools, destination):
    target = KindTarget(name, destination / source.name, tools.kubectl)
    nodes = probe(
        [tools.kind, "get", "nodes", "--name", name],
        tools.docker_env,
        f"could not inspect the local kind cluster for {source.name}",
    )
    if nodes.split() != [target.node.encode()]:
        pytest.fail(
            f"{source.name} requires one disposable kind control-plane node",
            pytrace=False,
        )
    raw = probe(
        [tools.kind, "get", "kubeconfig", "--name", name],
        tools.docker_env,
        f"could not read the local kind kubeconfig for {source.name}",
    )
    try:
        native = parse_config(raw)
        endpoint = native_connection(native, target.context)
        selected = parse_config(source.read_bytes())
        if selected != native:
            raise ValueError
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError):
        pytest.fail(
            f"{source.name} does not match the disposable local kind target",
            pytrace=False,
        )

    # Use the independently read, parsed kind configuration from now on. The
    # originally supplied file can change without altering where writes go.
    with os.fdopen(
        os.open(target.kubeconfig, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w"
    ) as snapshot:
        json.dump(native, snapshot)
    return target, endpoint


def common_files():
    for name in (
        "access.yaml",
        "root-create-grant.yaml",
        "root-creator.yaml",
        "root-create-target-identity-read.yaml",
    ):
        required_file(CHECKOUT_MANIFESTS / name, name)
    for name in ("argocd-accounts.json", "argocd-rbac.json"):
        required_file(CHECKOUT_ARGO_PATCHES / name, name)


def argo_apis(target):
    target.preflight_read(
        "namespace",
        "argocd",
        "-o",
        "name",
        failure=f"{target.kubeconfig.name}: could not read the argocd namespace",
    )
    for path, kind in (
        ("applications", "Applications"),
        ("appprojects", "AppProjects"),
    ):
        target.preflight_read(
            "--raw",
            f"/apis/argoproj.io/v1alpha1/namespaces/argocd/{path}?limit=1",
            failure=f"{target.kubeconfig.name}: could not read the Argo {kind} API",
        )


def argo_access(target):
    target.preflight_read(
        "-n",
        "argocd",
        "configmaps",
        "argocd-cm",
        "argocd-rbac-cm",
        "-o",
        "name",
        failure="could not read the Argo ConfigMaps",
    )
    service = "could not read the Argo server Service on port 443"
    port = target.preflight_read(
        "-n",
        "argocd",
        "service",
        "argocd-server",
        "-o",
        "jsonpath={.spec.ports[?(@.port==443)].port}",
        failure=service,
    )
    if port != b"443":
        pytest.fail(service, pytrace=False)
    tls = "could not load the Argo server TLS certificate"
    cert = target.preflight_read(
        "-n",
        "argocd",
        "secret",
        "argocd-secret",
        "-o",
        r"jsonpath={.data.tls\.crt}",
        failure=tls,
    )
    try:
        ssl.create_default_context(
            cadata=b64decode(cert, validate=True).decode("ascii")
        )
    except (OSError, ValueError):
        raise pytest.fail.Exception(tls, pytrace=False) from None
    admin = "could not read the Argo initial admin credential"
    credential = target.preflight_read(
        "-n",
        "argocd",
        "secret",
        "argocd-initial-admin-secret",
        "-o",
        'go-template={{if index .data "password"}}present{{end}}',
        failure=admin,
    )
    if credential != b"present":
        pytest.fail(admin, pytrace=False)


@pytest.fixture(scope="module")
def create_lab(tmp_path_factory, rehearsal_environment):
    """Validate both create targets before either create test can run."""
    directory = lab_directory("PERFENG_ROOT_CREATE_LAB")
    primary = required_file(directory / "admin.kubeconfig", "admin.kubeconfig")
    secondary = required_file(directory / "foreign.kubeconfig", "foreign.kubeconfig")
    common_files()
    for name in ("packages.json", "provenance.json", "trusted-root.json"):
        required_file(FIXTURE / name, f"create checkout fixture {name}")
    name = cluster_name("PERFENG_ROOT_CREATE_CLUSTER", "perfeng-82-disposable")
    foreign_name = f"{name.removesuffix('-disposable')}-foreign"
    configs = tmp_path_factory.mktemp("create-targets")
    tools = rehearsal_tools(configs, rehearsal_environment)
    required_tool("openssl")
    required_tool("curl")
    target, endpoint = validated_target(primary, name, tools, configs)
    foreign, foreign_endpoint = validated_target(
        secondary, foreign_name, tools, configs
    )
    if endpoint == foreign_endpoint or target.cluster_uid() == foreign.cluster_uid():
        pytest.fail(
            "root create requires distinct primary and foreign kind targets",
            pytrace=False,
        )
    argo_apis(target)
    argo_apis(foreign)
    argo_access(target)
    return target, foreign, tools


@pytest.fixture(scope="module")
def sync_lab(tmp_path_factory, rehearsal_environment):
    """Validate the sync target, audit setup and retained checkout inputs."""
    directory = lab_directory("PERFENG_ROOT_SYNC_LAB")
    primary = required_file(directory / "admin.kubeconfig", "admin.kubeconfig")
    retained = required_directory(
        setting("PERFENG_ROOT_SYNC_RELEASE"), "PERFENG_ROOT_SYNC_RELEASE"
    )
    for name in (
        "receipt.json",
        "policy.dsse.json",
        "approval.dsse.json",
        "approval-membership.json",
        "layout/index.json",
        "layout/oci-layout",
    ):
        required_file(retained / name, f"retained {name}")
    required_directory(retained / "layout/blobs/sha256", "retained layout/blobs/sha256")
    trusted_root = required_file(
        setting("PERFENG_ROOT_SYNC_TRUSTED_ROOT"), "PERFENG_ROOT_SYNC_TRUSTED_ROOT"
    )
    required_file(directory / "audit-policy.yaml", "audit-policy.yaml")
    common_files()
    for name in (
        "root-sync-grant.yaml",
        "root-sync-target-identity-read.yaml",
        "root-sync-writer.yaml",
    ):
        required_file(CHECKOUT_MANIFESTS / name, name)
    name = cluster_name("PERFENG_ROOT_SYNC_CLUSTER", "perfeng-83-disposable")
    configs = tmp_path_factory.mktemp("sync-target")
    tools = rehearsal_tools(configs, rehearsal_environment)
    required_tool("curl")
    target, _ = validated_target(primary, name, tools, configs)
    target.cluster_uid()
    argo_apis(target)
    argo_access(target)
    return SyncLab(target, retained, trusted_root, tools)


def secret_lab(tmp_path_factory, environment, prefix, default):
    directory = lab_directory(f"PERFENG_{prefix}_LAB")
    name = cluster_name(f"PERFENG_{prefix}_CLUSTER", default)
    configs = tmp_path_factory.mktemp("secret-target")
    tools = rehearsal_tools(configs, environment, needs_argo=False)
    target, _ = validated_target(directory / "admin.kubeconfig", name, tools, configs)
    return target, tools


@pytest.fixture(scope="module")
def postgres_lab(tmp_path_factory, rehearsal_environment):
    """Refuse writes unless the supplied config matches the local disposable node."""
    return secret_lab(
        tmp_path_factory, rehearsal_environment, "POSTGRES", "perfeng-pg20-disposable"
    )


def registered_secret_lab(tmp_path_factory, environment, prefix, default):
    target, tools = secret_lab(tmp_path_factory, environment, prefix, default)
    registration = json.loads(
        (setting(f"PERFENG_{prefix}_LAB") / "registration.json").read_bytes()
    )
    assert registration["context"] == target.context
    assert registration["kubeSystemUid"] == target.cluster_uid()
    assert target.obj("version")["serverVersion"]["gitVersion"] == "v1.35.0"
    return target, tools


@pytest.fixture(scope="module")
def e3_lab(tmp_path_factory, rehearsal_environment):
    return registered_secret_lab(
        tmp_path_factory, rehearsal_environment, "E3", "perfeng-e3131-disposable"
    )


@pytest.fixture(scope="module")
def drain_lab(tmp_path_factory, rehearsal_environment):
    return registered_secret_lab(
        tmp_path_factory, rehearsal_environment, "DRAIN", "perfeng-drain25-disposable"
    )


@pytest.fixture(scope="module")
def storage_lab(tmp_path_factory, rehearsal_environment):
    return registered_secret_lab(
        tmp_path_factory,
        rehearsal_environment,
        "STORAGE19",
        "perfeng-storage19-disposable",
    )
