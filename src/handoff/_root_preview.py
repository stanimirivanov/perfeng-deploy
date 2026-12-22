"""Read-only comparison of a verified candidate graph with an identified target."""

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, replace
import hashlib
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile, TemporaryDirectory
import subprocess  # noqa: S404 -- fixed kubectl verbs and request paths
from typing import Any

from .canonical_json import encode, parse_json
from .delivery.checkout import approved_root
from .errors import Code, Refused
from ._root_hold import root_hold
from ._validation import mapping, objects
from .trust import resolve_approval
from .oci_release import verified_root

Doc = dict[str, Any]
RESOURCES = {
    "Namespace": "namespaces",
    "Job": "jobs.batch",
    "ServiceAccount": "serviceaccounts",
    "AppProject": "appprojects.argoproj.io",
    "Application": "applications.argoproj.io",
    "ValidatingAdmissionPolicy": "validatingadmissionpolicies.admissionregistration.k8s.io",
    "ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings.admissionregistration.k8s.io",
}
APPS_PATH = "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications"


def digest_of(value: object) -> str:
    return byte_digest(encode(value))


def byte_digest(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


@dataclass(frozen=True)
class Target:
    """A kubectl context and credential for the registered cluster UID."""

    kubeconfig: Path
    context: str
    uid: str

    @classmethod
    def from_registration(cls, path: Path) -> "Target":
        with path.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise Refused("oversized Infrastructure registration")
        record = parse_json(raw)
        fields = ("kubeconfig", "context", "kubeSystemUid")
        if type(record.get("schemaVersion")) is not int or record["schemaVersion"] != 1:
            raise Refused("unsupported Infrastructure registration version")
        if not all(
            isinstance(record.get(k), str) and record[k].strip() for k in fields
        ):
            raise Refused("select a completed Infrastructure registration")
        kubeconfig = Path(record["kubeconfig"])
        if not kubeconfig.is_absolute() or not kubeconfig.is_file():
            raise Refused("registered kubeconfig unavailable")
        return cls(kubeconfig, record["context"], record["kubeSystemUid"])

    def kubectl(self, *args: str, data: bytes | None = None) -> bytes:
        argv = [
            "kubectl",
            "--kubeconfig",
            str(self.kubeconfig.resolve()),
            "--context",
            self.context,
            "--request-timeout=8s",
            *args,
        ]
        with TemporaryDirectory() as cache:
            result = subprocess.run(  # noqa: S603 -- fixed target API operations
                [*argv, "--cache-dir", cache],
                input=data,
                capture_output=True,
                timeout=12,
                check=True,
                env={
                    "PATH": os.environ.get("PATH", os.defpath),
                    "LANG": "C",
                    "HOME": cache,
                },
            )
        return result.stdout

    def get(self, kind: str, name: str, *, namespace: str | None = None) -> Doc | None:
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", name):
            raise Refused("invalid target resource name")
        if namespace is None and kind in {
            "AppProject",
            "Application",
            "ServiceAccount",
        }:
            namespace = "argocd"
        namespace_args = ["--namespace", namespace] if namespace else []
        try:
            raw = self.kubectl(
                "get",
                RESOURCES[kind],
                name,
                *namespace_args,
                "--ignore-not-found",
                "-o",
                "json",
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused(
                f"could not observe {kind}/{name} on the selected target"
            ) from exc
        if not raw:
            return None
        obj = parse_json(raw)
        meta = obj.get("metadata")
        if not isinstance(meta, dict) or (
            obj.get("kind"),
            meta.get("name"),
            meta.get("namespace"),
        ) != (kind, name, namespace):
            raise Refused(f"unexpected identity observing {kind}/{name}")
        return obj

    def config_view(self, output: str) -> bytes:
        try:
            return self.kubectl(
                "config", "view", "--minify", "--flatten", "--raw", "-o", output
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused("could not read registered Kubernetes connection") from exc

    @contextmanager
    def snapshot(self) -> Generator["Target"]:
        """Pin the selected native kubeconfig for one read-only invocation."""
        temporary = os.environ.get("TMPDIR")
        if temporary == "":
            raise Refused("TMPDIR must name a private temporary directory")
        raw = self.config_view("json")
        users = objects(parse_json(raw).get("users") or [], "selected kubeconfig users")
        for entry in users:
            user = mapping(entry.get("user"), "selected kubeconfig credentials")
            if user.keys() & {"as", "as-uid", "as-groups", "as-user-extra"}:
                raise Refused(
                    "use the registered reader without impersonation", code=Code.ACCESS
                )
            if user.keys() & {"tokenFile", "exec", "auth-provider"}:
                raise Refused(
                    "use a static credential for the registered migration reader"
                )
        # An explicit TMPDIR is the operator's credential custody location.
        with NamedTemporaryFile(prefix="perfeng-migration-", dir=temporary) as config:
            config.write(raw)
            config.flush()
            yield replace(self, kubeconfig=Path(config.name))

    def connection(self) -> Doc:
        """Read only the selected cluster stanza, including its resolved CA."""
        cluster = parse_json(self.config_view("jsonpath={.clusters[0].cluster}"))
        server = cluster.get("server")
        if (
            not isinstance(server, str)
            or not server.startswith("https://")
            or not cluster.get("certificate-authority-data")
            or cluster.get("insecure-skip-tls-verify")
        ):
            raise Refused("expected an HTTPS Kubernetes endpoint with an enrolled CA")
        return {
            key: cluster.get(key)
            for key in (
                "server",
                "certificate-authority-data",
                "tls-server-name",
                "proxy-url",
            )
        }

    def same_server(self, other: "Target") -> bool:
        return self.connection() == other.connection()

    def actor(self) -> Doc:
        try:
            reply = parse_json(self.kubectl("auth", "whoami", "-o", "json"))
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused(
                "cannot authenticate the dedicated Kubernetes writer"
            ) from exc
        info = mapping(reply.get("status"), "identity status").get("userInfo")
        if not isinstance(info, dict):
            raise Refused("cannot authenticate the dedicated Kubernetes writer")
        return info

    def submit_root(self, root: Doc) -> str:
        try:
            self.kubectl("create", "--raw", APPS_PATH, "-f", "-", data=encode(root))
        except (OSError, subprocess.SubprocessError):
            return "unacknowledged"
        return "acknowledged"

    def check_identity(self) -> None:
        ns = self.get("Namespace", "kube-system")
        if not ns or ns["metadata"].get("uid") != self.uid:
            raise Refused("selected cluster differs from registered UID")


def matches(desired: Doc, live: Doc) -> bool:
    # Ignore server-managed fields. An active operation or deletion precludes a match.
    meta = live["metadata"]
    if "deletionTimestamp" in meta or "operation" in live:
        return False
    for field, expected in desired["metadata"].items():
        observed = meta.get(field)
        if isinstance(expected, dict) and isinstance(observed, dict):
            if any(observed.get(k) != v for k, v in expected.items()):
                return False
        elif observed != expected:
            return False
    return all(live.get(k) == v for k, v in desired.items() if k != "metadata")


def observe(target: Target, desired: Doc) -> Doc:
    kind, name = desired["kind"], desired["metadata"]["name"]
    live = target.get(kind, name)
    row: Doc = {"kind": kind, "name": name, "observation": "absent"}
    if live is not None:
        row.update(
            uid=live["metadata"].get("uid"),
            observation="desired-fields-match" if matches(desired, live) else "differs",
        )
    return row


def preview(
    directory: Path,
    digest: str,
    target: Target,
    enrollment: Path | None = None,
    hold_project_uid: str | None = None,
) -> Doc:
    """Inspect retained intent and live objects. Observations never authorize writes."""
    if hold_project_uid is not None and enrollment is None:
        raise Refused("checkout enrollment required for admission")
    approval = None
    if enrollment is None:
        root, children = verified_root(directory, digest)
    else:
        root, children, approval = approved_root(directory, digest, enrollment)

    def check_policy() -> None:
        if (
            enrollment is not None
            and resolve_approval(enrollment, digest, retained=directory) != approval
        ):
            raise Refused("policy changed during preview")

    check_policy()
    target.check_identity()
    name = root["spec"]["project"]
    project = target.get("AppProject", name)
    policy: Doc = {"name": name, "observation": "absent"}
    if project:
        if not isinstance(project.get("spec"), dict):
            raise Refused("invalid observed AppProject spec")
        policy.update(
            observation="present",
            uid=project["metadata"].get("uid"),
            specDigest=digest_of(project["spec"]),
        )
    report = {
        "descriptor": digest,
        "context": target.context,
        "clusterUid": target.uid,
        "project": policy,
        "root": {**observe(target, root), "desired": root},
        "children": [observe(target, child) for child in children],
    }
    target.check_identity()
    check_policy()
    if approval:
        report["approval"] = {
            "commit": approval.approval_commit,
            "policyVersion": approval.version,
            "bundle": approval.bundle,
            "policyDigest": byte_digest(approval.policy_bytes),
        }
    if hold_project_uid is not None:
        report["admission"] = root_hold(root, children, project or {}, hold_project_uid)
    return report
