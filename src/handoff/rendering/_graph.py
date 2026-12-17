"""Resolve last-source-wins Argo resources and visit discovered Applications."""

from dataclasses import dataclass, field
from handoff.models import Record
from handoff.errors import Refused
from handoff._validation import (
    mapping,
    required_text,
    strings,
    only,
    SourceRefusal as Refusal,
)
from .ports import Renderer
from typing import Any

Doc = dict[str, Any]


@dataclass(frozen=True, slots=True)
class Application:
    name: str
    namespace: str
    destination: str
    sources: list[Doc]


def namespace(value: object, location: str | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise Refusal("expected a non-empty namespace", location=location)
    return value


def application(doc: Doc) -> Application:
    spec = doc.get("spec")
    meta = doc.get("metadata")
    if (
        not isinstance(meta, dict)
        or not isinstance(meta.get("name"), str)
        or not isinstance(spec, dict)
    ):
        raise Refusal("invalid Application identity or spec")
    name = meta["name"]
    dest = spec.get("destination")
    if (
        not isinstance(dest, dict)
        or dest.get("server") != "https://kubernetes.default.svc"
        or "namespace" not in dest
    ):
        raise Refusal(f"Application {name} has an unresolved target destination")
    location = f"Application {name}"
    app_namespace = namespace(meta.get("namespace", "argocd"), location)
    destination = namespace(dest["namespace"], location)
    sync = spec.get("syncPolicy", {})
    automated = sync.get("automated") if isinstance(sync, dict) else True
    if automated is not None and (
        not isinstance(automated, dict) or automated.get("enabled") is not False
    ):
        raise Refusal("selected Application must use manual sync at its delivery gate")
    if "source" in spec and "sources" in spec:
        raise Refusal(f"Application {name} has ambiguous source selection")
    sources = spec.get("sources", [spec.get("source")])
    if (
        not isinstance(sources, list)
        or not sources
        or not all(isinstance(s, dict) for s in sources)
    ):
        raise Refusal(f"Application {name} has no selected sources")
    return Application(name, app_namespace, destination, sources)


def identity(obj: Doc, destination: str) -> tuple[str, str, str, str]:
    api, kind, meta = obj.get("apiVersion"), obj.get("kind"), obj.get("metadata")
    if (
        not isinstance(api, str)
        or not isinstance(kind, str)
        or not isinstance(meta, dict)
        or not isinstance(meta.get("name"), str)
    ):
        raise Refusal("malformed source or resource")
    effective_namespace = namespace(meta.get("namespace", destination))
    return api.rpartition("/")[0], kind, effective_namespace, meta["name"]


@dataclass
class Traversal:
    render: Renderer
    target: Doc
    foundations: list[str]
    visited: set[tuple[str, str]] = field(default_factory=set)
    records: list[Record] = field(default_factory=list)
    applications: list[Doc] = field(default_factory=list)

    def visit(self, app: Application, stage: str) -> None:
        key = (app.namespace, app.name)
        if key in self.visited:
            raise Refusal(f"duplicate or cyclic Application {app.name}")
        self.visited.add(key)
        resources: dict[tuple[str, str, str, str], Record] = {}
        for source in app.sources:
            rev = source.get("targetRevision", "unresolved")
            self.applications.append(
                dict(
                    name=app.name,
                    revision=rev,
                    source=source.get("path"),
                    repository=source.get("repoURL"),
                    namespace=app.destination,
                    stage=stage,
                )
            )
            try:
                for obj in self.render(source, app.destination, app.name, self.target):
                    resources[identity(mapping(obj, "manifest"), app.destination)] = (
                        Record(app.name, rev, stage, app.destination, obj)
                    )
            except Refused as exc:
                raise Refusal(
                    str(exc),
                    location=f"Application {app.name} revision {rev} source {source.get('path', '?')}",
                ) from exc
        for record in resources.values():
            obj = record.manifest
            if (obj["apiVersion"], obj["kind"]) == (
                "argoproj.io/v1alpha1",
                "Application",
            ):
                child = application(obj)
                self.visit(
                    child,
                    "foundations" if child.name in self.foundations else "workloads",
                )
            self.records.append(record)


def graph(selection: Doc, render: Renderer) -> tuple[list[Record], list[Doc]]:
    """Traverse the manual Application graph with the supplied source renderer.

    Args:
        selection: Selected root, target capabilities and foundation Applications.
        render: Source renderer implementing last-source-wins input ordering.
    Returns:
        Effective manifest records and provenance for every selected source.
    Raises:
        Refused: An Application is ambiguous, cyclic, automatic or unrenderable.
    """
    target = selection["target"]
    only(target, {"kubeVersion", "apiVersions"}, "target settings")
    required_text(target.get("kubeVersion"), "kubeVersion")
    strings(target.get("apiVersions", []), "apiVersions")
    traversal = Traversal(render, target, selection["foundationApplications"])
    traversal.visit(application(selection["root"]), "root")
    return traversal.records, traversal.applications
