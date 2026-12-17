"""Compose the reviewed native installer manifests and their pinned inputs."""

import re
from collections.abc import Callable
from typing import Any

import yaml

from handoff._validation import (
    SourceRefusal as Refusal,
    mapping,
    objects,
    required_text,
)
from handoff.canonical_json import encode, parse_json
from handoff.errors import Refused
from handoff.models import Record

from ._git import Sources
from .ports import ToolRunner

Doc = dict[str, Any]
STEPS = (
    "configmaps",
    "bucket",
    "database-roles",
    "keycloak-database",
    "migration",
    "schema-qualification",
    "runtime-grants",
    "execution-registry",
)


def installer_root(revision: object, repository: str) -> Doc:
    """Select the immutable graph at the reviewed manual enrollment locator."""
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise Refusal("installer root must select a full immutable revision")
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {
            "name": "perfeng-checkout-439-root",
            "namespace": "argocd",
            "labels": {
                "app.kubernetes.io/managed-by": "perfeng-deploy",
                "perfeng.io/environment": "checkout-439",
            },
        },
        "spec": {
            "project": "default",
            "source": {
                "repoURL": repository,
                "targetRevision": revision,
                "path": "gitops/environments/checkout-439",
            },
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": "argocd",
            },
            "syncPolicy": {
                "automated": {"enabled": False, "prune": False, "selfHeal": False},
                "syncOptions": ["CreateNamespace=false"],
            },
        },
    }


def image_digest(value: object) -> str:
    image = required_text(value, "component image")
    if not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", image):
        raise Refusal("component image must select an immutable digest")
    return image


def bind_migration(job: Doc, graph: list[Record], component: Doc) -> None:
    image = image_digest(component.get("image"))
    if image.partition("@")[0] != "ghcr.io/stanimirivanov/perfeng-control-plane":
        raise Refusal("unexpected Control Plane image repository")
    source_revision = required_text(
        component.get("sourceRevision"), "Control Plane source revision"
    )
    if (
        component.get("sourceRepository")
        != "https://github.com/stanimirivanov/perfeng-control-plane.git"
        or not re.fullmatch(r"[a-f0-9]{40}", source_revision)
    ):
        raise Refusal("invalid Control Plane release provenance")

    servers = [
        container
        for record in graph
        if record.application == "perfeng-checkout-439-control-plane"
        and record.manifest["kind"] == "Deployment"
        and record.manifest["metadata"].get("name") == "control-plane"
        and record.manifest["metadata"].get("namespace", record.namespace)
        == job["metadata"]["namespace"]
        for container in objects(
            record.manifest["spec"]["template"]["spec"]["containers"],
            "server containers",
        )
        if container.get("name") == "control-plane"
    ]
    if len(servers) != 1 or servers[0].get("image") != image:
        raise Refusal(
            "rendered Control Plane server image differs from the selected release"
        )

    containers = objects(
        job["spec"]["template"]["spec"]["containers"], "migration containers"
    )
    if len(containers) != 1 or containers[0].get("name") != "migrate":
        raise Refusal("expected one migrate container")
    if image_digest(containers[0].setdefault("image", image)) != image:
        raise Refusal("migration image differs from the selected Control Plane release")
    annotations = job["metadata"].setdefault("annotations", {})
    if (
        annotations.setdefault("perfeng.io/source-revision", source_revision)
        != source_revision
    ):
        raise Refusal(
            "migration source revision differs from the selected Control Plane release"
        )


def bind_inputs(obj: Doc, step: str, read: Callable[[str], bytes]) -> None:
    if step == "configmaps":
        obj["data"] = {
            name: read(name).decode()
            for name in ("schema-qualification.sql", "runtime-grants.sql", "bucket.sh")
        }
    elif step in {"database-roles", "keycloak-database"}:
        obj["spec"]["template"]["spec"]["containers"][0]["args"] = [
            read(step + ".sh").decode()
        ]
    elif step == "execution-registry":
        for container in obj["spec"]["template"]["spec"]["containers"]:
            identity = parse_json(read(container["name"]))
            container["args"].append(image_digest(identity.get("image")))


def check_pod_security(obj: Doc, tools: ToolRunner) -> None:
    if (obj.get("apiVersion"), obj.get("kind")) != ("batch/v1", "Job"):
        raise Refusal("expected a batch/v1 preparation Job")
    template = mapping(obj["spec"]["template"], "preparation Job template")
    result = parse_json(
        tools.run(
            ["check-preparation-pod"], input_text=encode(template).decode()
        ).encode()
    )
    violation = result.get("violation")
    if violation != "":
        raise Refusal(required_text(violation, "preparation Pod security result"))


def preparation(
    read_selection: Callable[[str], bytes],
    store: Sources,
    revision: str,
    graph: list[Record],
    selected_component: Callable[[], Doc],
) -> list[Record]:
    """Read each Deploy manifest in install order and resolve its required inputs."""
    pins = parse_json(read_selection("preparation/inputs.json"))

    def read(name: str) -> bytes:
        return store.blob(mapping(pins.get(name), f"pinned input {name}"))

    records = []
    for step in STEPS:
        try:
            obj = mapping(
                yaml.safe_load(read_selection(f"preparation/{step}.yaml")),
                "preparation manifest",
            )
            if step == "migration":
                bind_migration(obj, graph, selected_component())
            else:
                bind_inputs(obj, step, read)
            namespace = required_text(obj["metadata"].get("namespace"), "namespace")
            if step != "configmaps":
                check_pod_security(obj, store.tools)
            elif (obj.get("apiVersion"), obj.get("kind")) != ("v1", "ConfigMap"):
                raise Refusal("expected a v1 preparation ConfigMap")
        except Refused as exc:
            raise Refusal(str(exc), location=f"preparation step {step}") from exc
        except (
            KeyError,
            AttributeError,
            IndexError,
            TypeError,
            UnicodeError,
            yaml.YAMLError,
        ) as exc:
            raise Refusal(
                "invalid preparation manifest or input",
                location=f"preparation step {step}",
            ) from exc
        stage = "preparation-inputs" if step == "configmaps" else "preparation"
        records.append(Record("named-preparation", revision, stage, namespace, obj))
    return records
