"""Partition the selected graph into Argo workload, enrollment and installer layers."""

from copy import deepcopy
from pathlib import Path
import re
import tempfile
from typing import Any

from handoff._formats import V2
from handoff._oci import CONFIG, EMPTY, REGISTRY, installed_packages
from handoff._validation import BundleRefusal, mapping
from handoff.canonical_json import encode, parse_json
from handoff.models import Record, ReleaseInputs
from ._content import derive_handoff, digest
from ._pack import Layout
from ._sbom import sbom
from ._verify import verify_layout

Doc = dict[str, Any]


def dns_label(value: object) -> str:
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?", value)
        or ".." in value
    ):
        raise BundleRefusal("invalid Application or project name")
    return value


def check_object(obj: Doc) -> None:
    annotations = mapping(
        mapping(obj.get("metadata"), "metadata").get("annotations", {}), "annotations"
    )
    if obj.get("kind") == "Secret" and (obj.get("data") or obj.get("stringData")):
        raise BundleRefusal(
            "private Secret data must be supplied through the external handoff"
        )
    if any(
        key in annotations
        for key in (
            "helm.sh/hook",
            "argocd.argoproj.io/hook",
            "kubectl.kubernetes.io/last-applied-configuration",
        )
    ):
        raise BundleRefusal(
            "remove snapshots and unclassified hooks before OCI publication"
        )


def retarget(app: Doc, project: str, ref: str, path: str) -> Doc:
    obj = deepcopy(app)
    repo, revision = ref.split("@")
    spec = obj["spec"]
    spec.pop("sources", None)
    spec["source"] = {
        "repoURL": f"oci://{repo}",
        "targetRevision": revision,
        "path": path,
    }
    spec["project"] = project
    return obj


class Partition:
    def __init__(self, inputs: ReleaseInputs):
        self.project = dns_label(inputs.selection.get("enrollmentProject"))
        if self.project == "default":
            raise BundleRefusal("select the enrolled non-default AppProject")
        self.members: list[Doc] = []
        self.data: dict[str, bytes] = {}
        self.root = inputs.root["metadata"]["name"]

    def add(self, record: Record, artifact: str, directory: str) -> None:
        check_object(record.manifest)
        path = f"{directory}/{len(self.members):04d}.json"
        data = encode(record.manifest)
        self.members.append(
            dict(
                application=record.application,
                revision=record.revision,
                stage=record.stage,
                namespace=record.namespace,
                owner="installer" if artifact == "installer" else "argo",
                artifact=artifact,
                path=path,
                digest=digest(data),
            )
        )
        self.data[path] = data

    def files(self, artifact: str) -> dict[str, bytes]:
        return {
            row["path"]: self.data[row["path"]]
            for row in self.members
            if row["artifact"] == artifact
        }

    def select(self, inputs: ReleaseInputs) -> None:
        for row in inputs.graph:
            obj = row.manifest
            check_object(obj)
            if row.application != self.root:
                if obj["kind"] in {"Application", "AppProject"}:
                    raise BundleRefusal("nested Argo enrollment in workload layer")
                self.add(row, "workload", "apps/" + dns_label(row.application))
            elif (
                obj["kind"] == "AppProject" and obj["metadata"]["name"] == self.project
            ):
                if digest(encode(obj)) != inputs.selection.get(
                    "externalizedProjectDigest"
                ):
                    raise BundleRefusal(
                        "review the selected project digest before externalizing its policy"
                    )
                continue
            elif obj["kind"] in {"Namespace", "Application"}:
                self.add(row, "enrollment", "root")
            else:
                raise BundleRefusal("unsupported root enrollment resource")
        for row in inputs.native:
            self.add(row, "installer", "preparation")

    def rewrite_children(self, workload_ref: str) -> None:
        for row in self.members:
            if row["artifact"] != "enrollment":
                continue
            path = row["path"]
            doc = parse_json(self.data[path])
            if doc["kind"] == "Application":
                child = dns_label(doc["metadata"]["name"])
                data = encode(
                    retarget(doc, self.project, workload_ref, "apps/" + child)
                )
                row["digest"] = digest(data)
                self.data[path] = data


def assemble(inputs: ReleaseInputs, layout: Layout) -> str:
    parts = Partition(inputs)
    parts.select(inputs)
    repo = f"{REGISTRY}/{installed_packages()[1]}@"
    empty = layout.blob(EMPTY, b"{}")
    workload = repo + layout.manifest(empty, parts.files("workload"))["digest"]
    parts.rewrite_children(workload)
    enrollment = repo + layout.manifest(empty, parts.files("enrollment"))["digest"]
    root = retarget(inputs.root, parts.project, enrollment, "root")
    check_object(root)
    index = {
        key: inputs.selection[key] for key in ("target", "stages", "runtimeTemplates")
    }
    index.update(
        members=parts.members,
        applications=inputs.applications,
        deployRevision=inputs.revision,
        enrollmentProject=parts.project,
        componentSboms=inputs.selection.get("componentSboms", {}),
    )
    installer = parts.files("installer")
    installer.update(
        {
            "root.json": encode(root),
            "payload.json": encode(index),
            "delivery.json": encode(inputs.deliveries),
            "handoff.json": encode(
                derive_handoff(index, parts.data, inputs.deliveries)
            ),
            "sbom.json": encode(sbom(index, parts.data)),
        }
    )
    config = layout.blob(
        CONFIG,
        encode(
            {
                "format": V2,
                "targetCapabilities": index["target"]["apiVersions"],
                "workload": workload,
                "enrollment": enrollment,
            }
        ),
    )
    return layout.finish(layout.manifest(config, installer))


def build_layout(inputs: ReleaseInputs, output: Path) -> str:
    """Pack selected release inputs into a new offline OCI layout and return D."""
    if output.exists() or output.is_symlink():
        raise BundleRefusal(
            "choose a new output directory; existing publications are retained"
        )
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        path = Path(temp) / "layout"
        identity = assemble(inputs, Layout(path))
        releases, argo = installed_packages()
        verify_layout(
            path,
            identity,
            release_repo=f"{REGISTRY}/{releases}",
            argo_repo=f"{REGISTRY}/{argo}",
            enrollment_project=inputs.selection["enrollmentProject"],
        )
        path.rename(output)
    return identity
