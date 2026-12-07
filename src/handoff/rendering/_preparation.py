"""Compose the reviewed native installer manifests and their pinned inputs."""

import re
from collections.abc import Callable
from typing import Any

import yaml

from handoff._validation import SourceRefusal as Refusal, mapping, required_text
from handoff.canonical_json import parse_json
from handoff.errors import Refused
from handoff.models import Record

from ._git import Sources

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
    elif step == "migration":
        image_digest(obj["spec"]["template"]["spec"]["containers"][0].get("image"))
    elif step == "execution-registry":
        for container in obj["spec"]["template"]["spec"]["containers"]:
            identity = parse_json(read(container["name"]))
            container["args"].append(image_digest(identity.get("image")))


def preparation(
    read_selection: Callable[[str], bytes], store: Sources, revision: str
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
            bind_inputs(obj, step, read)
            namespace = required_text(obj["metadata"].get("namespace"), "namespace")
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
