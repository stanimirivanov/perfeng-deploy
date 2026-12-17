"""Check the enrolled Application graph against exact release content addresses."""

import re
from collections.abc import Mapping
from typing import Any

from handoff._validation import mapping, objects, required_text, strings
from handoff.canonical_json import parse_json
from ._read import check, sha


Doc = dict[str, Any]
DNS_NAME = re.compile(r"[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?")


def manifest(raw: bytes) -> Doc:
    """Refuse lists, private contents, reconciliation hooks and invalid resources."""
    obj = parse_json(raw)
    kind = required_text(obj.get("kind"), "kind")
    required_text(obj.get("apiVersion"), "apiVersion")
    meta = mapping(obj.get("metadata"), "metadata")
    required_text(meta.get("name") or meta.get("generateName"), "resource name")
    check(
        not kind.endswith("List") and kind != "AppProject",
        "unsupported release resource",
    )
    check(
        kind != "Secret" or not (obj.get("data") or obj.get("stringData")),
        "private Secret content",
    )
    annotations = mapping(meta.get("annotations", {}), "annotations")
    check(
        not any(
            k.startswith(("helm.sh/hook", "argocd.argoproj.io/hook"))
            for k in annotations
        )
        and "kubectl.kubernetes.io/last-applied-configuration" not in annotations,
        "unclassified hook or last-applied snapshot",
    )
    return obj


class Scope:
    def __init__(self, index: Doc, root: Doc, project: str, repository: str) -> None:
        self.project = project
        self.repository = repository
        check(
            project
            and project != "default"
            and index.get("enrollmentProject") == project,
            "unenrolled project",
        )
        self.sources = objects(index.get("applications"), "applications")
        self.deploy_revision = required_text(
            index.get("deployRevision"), "deployRevision"
        )
        check(
            re.fullmatch(r"[a-f0-9]{40}", self.deploy_revision),
            "non-immutable Deploy revision",
        )
        self.stages = strings(index.get("stages"), "stages")
        for source in self.sources:
            for field in ("namespace", "revision", "stage", "repository", "source"):
                required_text(source.get(field), field)
            check(source["stage"] in self.stages, "unknown Application stage")
            check(
                re.fullmatch(r"[a-f0-9]{40}", source["revision"]),
                "non-immutable Application revision",
            )
        self.application_names = {
            required_text(row.get("name"), "application") for row in self.sources
        }
        self.root_name = required_text(root["metadata"].get("name"), "root name")
        check(self.root_name in self.application_names, "unindexed root Application")
        self.children: set[str] = set()
        self.workloads: set[str] = set()
        self.identities: set[tuple[str, str, str, str]] = set()

    def application(self, obj: Doc, digest: str, path: str) -> None:
        spec = mapping(obj.get("spec"), "Application spec")
        name = required_text(obj["metadata"].get("name"), "Application name")
        check(
            DNS_NAME.fullmatch(name) and name in self.application_names,
            "unexpected Application name",
        )
        dest = mapping(spec.get("destination"), "destination")
        check(
            all(
                row["namespace"] == dest.get("namespace")
                for row in self.sources
                if row["name"] == name
            )
            and dest
            == {
                "server": "https://kubernetes.default.svc",
                "namespace": required_text(
                    dest.get("namespace"), "destination namespace"
                ),
            },
            "Application destination mismatch",
        )
        check(
            obj.get("apiVersion") == "argoproj.io/v1alpha1"
            and obj["kind"] == "Application"
            and obj["metadata"].get("namespace") == "argocd"
            and spec.get("project") == self.project
            and "operation" not in obj
            and "sources" not in spec
            and spec.get("source")
            == {
                "repoURL": "oci://" + self.repository,
                "targetRevision": digest,
                "path": path,
            },
            "Application project or source mismatch",
        )
        auto = mapping(spec.get("syncPolicy", {}), "sync policy").get("automated")
        check(
            auto is None or isinstance(auto, dict) and auto.get("enabled") is False,
            "automatic sync refused",
        )

    def record(self, row: Doc, obj: Doc, digest: str) -> None:
        artifact = row["artifact"]
        kind = obj["kind"]
        app = row["application"]
        if artifact == "installer":
            check(
                row["owner"] == "installer"
                and kind in ("Job", "ConfigMap")
                and app == "named-preparation"
                and row["revision"] == self.deploy_revision
                and row["stage"] in self.stages
                and row["namespace"] == obj["metadata"].get("namespace"),
                "invalid installer resource",
            )
            return
        check(
            row["owner"] == "argo" and self.has_source(row),
            "Argo member source mismatch",
        )
        if artifact == "workload":
            check(
                app != self.root_name and kind != "Application",
                "invalid workload resource",
            )
            self.workloads.add(app)
        else:
            check(
                app == self.root_name and kind in {"Namespace", "Application"},
                "invalid enrollment resource",
            )
            if kind == "Application":
                child = required_text(obj["metadata"].get("name"), "child name")
                check(
                    child != self.root_name and child not in self.children,
                    "duplicate child",
                )
                self.application(obj, digest, "apps/" + child)
                self.children.add(child)
        identity = (
            obj["apiVersion"].split("/")[0],
            kind,
            required_text(
                obj["metadata"].get("namespace", row["namespace"]), "namespace"
            ),
            required_text(obj["metadata"].get("name"), "name"),
        )
        check(identity not in self.identities, "duplicate release resource")
        self.identities.add(identity)

    def has_source(self, member: Doc) -> bool:
        return any(
            (
                row.get("name"),
                row.get("revision"),
                row.get("namespace"),
                row.get("stage"),
            )
            == (
                member["application"],
                member["revision"],
                member["namespace"],
                member["stage"],
            )
            for row in self.sources
        )


def content(
    scope: Scope, rows: list[Doc], layers: Mapping[str, dict[str, bytes]], digest: str
) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    seen: dict[str, set[str]] = {k: set() for k in layers}
    for number, row in enumerate(rows):
        artifact = required_text(row.get("artifact"), "artifact")
        app = required_text(row.get("application"), "application")
        check(DNS_NAME.fullmatch(app) and artifact in layers, "invalid manifest index")
        base = {
            "workload": f"apps/{app}",
            "installer": "preparation",
            "enrollment": "root",
        }[artifact]
        path = f"{base}/{number:04d}.json"
        data = layers[artifact].get(path)
        check(
            data is not None and row.get("path") == path,
            "indexed manifest path mismatch",
        )
        assert data is not None  # noqa: S101 -- checked above
        check(sha(data) == row.get("digest"), "indexed manifest digest mismatch")
        for field in ("revision", "namespace", "owner", "stage"):
            required_text(row.get(field), field)
        scope.record(row, manifest(data), digest)
        seen[artifact].add(path)
        files[path] = data
    check(
        all(set(layers[k]) == names for k, names in seen.items()), "unindexed manifest"
    )
    check(
        scope.children
        == scope.application_names - {scope.root_name}
        == scope.workloads,
        "incomplete Application graph",
    )
    return files
