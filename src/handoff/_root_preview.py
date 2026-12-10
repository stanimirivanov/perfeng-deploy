"""Read-only comparison of a verified candidate graph with an identified target."""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import subprocess  # noqa: S404 -- read-only kubectl adapter
from typing import Any

from .canonical_json import encode, parse_json
from .delivery.checkout import approved_root
from .errors import Refused
from ._root_hold import root_hold
from .trust import resolve_approval
from .oci_release import verified_root

Doc = dict[str, Any]
RESOURCES = {
    "Namespace": "namespaces",
    "AppProject": "appprojects.argoproj.io",
    "Application": "applications.argoproj.io",
}


@dataclass(frozen=True)
class Target:
    """Registered identity selected by the operator for this read-only observation."""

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

    def get(self, kind: str, name: str) -> Doc | None:
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", name):
            raise Refused("invalid target resource name")
        namespace = [] if kind == "Namespace" else ["--namespace", "argocd"]
        args = [
            "kubectl",
            "--kubeconfig",
            str(self.kubeconfig.resolve()),
            "--context",
            self.context,
            "--request-timeout=8s",
            "get",
            RESOURCES[kind],
            name,
            *namespace,
            "--ignore-not-found",
            "-o",
            "json",
        ]
        try:
            with TemporaryDirectory() as cache:
                result = subprocess.run(  # noqa: S603 -- fixed verb and resource types
                    [*args, "--cache-dir", cache],
                    capture_output=True,
                    timeout=12,
                    check=True,
                    env={
                        "PATH": os.environ.get("PATH", os.defpath),
                        "LANG": "C",
                        "HOME": cache,
                    },
                )
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused(
                f"could not observe {kind}/{name} on the selected target"
            ) from exc
        if not result.stdout:
            return None
        obj = parse_json(result.stdout)
        meta = obj.get("metadata")
        if not isinstance(meta, dict) or (
            obj.get("kind"),
            meta.get("name"),
            meta.get("namespace"),
        ) != (kind, name, "argocd" if namespace else None):
            raise Refused(f"unexpected identity observing {kind}/{name}")
        return obj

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
            specDigest="sha256:" + hashlib.sha256(encode(project["spec"])).hexdigest(),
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
        }
    if hold_project_uid is not None:
        report["admission"] = root_hold(root, children, project or {}, hold_project_uid)
    return report
