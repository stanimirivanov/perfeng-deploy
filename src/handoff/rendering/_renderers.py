"""Render one extracted source using its selected Helm or Kustomize strategy."""

import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
import yaml
from .._validation import only, SourceRefusal as Refusal
from ._git import plain_path, Sources, Tools

Doc = dict[str, Any]


class Renderer(Protocol):
    """Render one source in an Application destination and target profile."""

    def __call__(
        self, source: Doc, namespace: str, name: str, target: Doc
    ) -> list[Doc]: ...


@dataclass(frozen=True, slots=True)
class Context:
    source: Doc
    directory: Path
    tools: Tools
    namespace: str
    name: str
    target: Doc


def check_kustomization(directory: Path, seen: set[Path]) -> Doc:
    """The offline profile accepts only local resources and generator inputs."""
    if directory in seen:
        raise Refusal("cyclic Kustomize resource directory")
    config = yaml.safe_load((directory / "kustomization.yaml").read_text())
    if config is None:
        raise Refusal("empty kustomization.yaml; supply a Kustomization object")
    only(
        config,
        {
            "apiVersion",
            "kind",
            "resources",
            "namespace",
            "patches",
            "generatorOptions",
            "configMapGenerator",
            "secretGenerator",
            "images",
            "replicas",
            "namePrefix",
            "nameSuffix",
        },
        "Kustomize source fields",
    )

    for resource in config.get("resources", []):
        path = local_input(directory, resource)
        if path.is_dir():
            check_kustomization(path, seen | {directory})
    for patch in config.get("patches", []):
        if "path" in patch:
            local_input(directory, patch["path"])
    check_generators(config, directory)
    assert isinstance(config, dict)
    return config


def helm(context: Context) -> str:
    source, directory, tools = context.source, context.directory, context.tools
    if "kustomize" in source:
        raise Refusal("ambiguous chart and Kustomize options")
    helm = source.get("helm", {})
    only(
        helm,
        {"releaseName", "valuesObject", "valueFiles", "values", "parameters"},
        "Helm options",
    )
    cmd = [
        "helm",
        "template",
        helm.get("releaseName", context.name),
        str(directory),
        "--namespace",
        context.namespace,
        "--kube-version",
        context.target["kubeVersion"],
        "--include-crds",
    ]
    for api in context.target.get("apiVersions", []):
        cmd.extend(["--api-versions", api])
    for file in helm.get("valueFiles", []):
        cmd.extend(["-f", str(directory / plain_path(file))])
    if "valuesObject" in helm or "values" in helm:
        cmd.extend(["-f", "-"])
    for p in helm.get("parameters", []):
        only(p, {"name", "value", "forceString"}, "Helm parameter")
        cmd.extend(
            [
                "--set-string" if p.get("forceString") else "--set",
                p["name"] + "=" + p["value"],
            ]
        )
    values = (
        json.dumps(helm["valuesObject"])
        if "valuesObject" in helm
        else helm.get("values")
    )
    return tools.run(cmd, input_text=values)


def kustomize(context: Context) -> str:
    source, directory, tools = context.source, context.directory, context.tools
    if "helm" in source:
        raise Refusal("selected chart has no Chart.yaml")
    kfile = directory / "kustomization.yaml"
    if not kfile.is_file():
        raise Refusal(
            "unsupported source layout; provide a reviewed Kustomize or Helm render"
        )
    opts = source.get("kustomize", {})
    only(
        opts,
        {
            "patches",
            "namespace",
            "namePrefix",
            "nameSuffix",
            "images",
            "replicas",
        },
        "Kustomize options",
    )
    config = check_kustomization(directory, set())
    if opts:
        for key, value in opts.items():
            if key == "patches":
                config.setdefault(key, []).extend(value)
            elif key in config and key in {
                "replicas",
                "images",
                "namePrefix",
                "nameSuffix",
            }:
                raise Refusal(f"ambiguous {key} override; verify Argo merge semantics")
            else:
                config[key] = value
        kfile.write_text(yaml.safe_dump(config))
        check_kustomization(directory, set())
    return tools.run(["kubectl", "kustomize", str(directory)])


class OfflineRenderer:
    def __init__(self, sources: Sources, tools: Tools, scratch: Path) -> None:
        self.sources, self.tools, self.scratch = sources, tools, scratch

    def __call__(
        self, source: Doc, namespace: str, name: str, target: Doc
    ) -> list[Doc]:
        only(
            source,
            {"repoURL", "targetRevision", "path", "helm", "kustomize"},
            "Application source options",
        )
        with tempfile.TemporaryDirectory(dir=self.scratch) as temporary:
            directory = Path(temporary)
            self.sources.extract(source, directory)
            render = helm if (directory / "Chart.yaml").is_file() else kustomize
            result = render(
                Context(source, directory, self.tools, namespace, name, target)
            )
            return [r for r in yaml.safe_load_all(result) if r is not None]


def local_input(directory: Path, value: str) -> Path:
    if not isinstance(value, str) or ":" in value or "//" in value or "?" in value:
        raise Refusal("select a pinned local Kustomize input")
    path = directory / plain_path(value)
    if not path.exists():
        raise Refusal("missing local Kustomize input; check the pinned source")
    return path


def check_generators(config: Doc, directory: Path) -> None:
    for kind in ("configMapGenerator", "secretGenerator"):
        for generator in config.get(kind, []):
            for file in generator.get("files", []):
                local_input(directory, file.split("=", 1)[-1])
            for file in generator.get("envs", []):
                local_input(directory, file)
