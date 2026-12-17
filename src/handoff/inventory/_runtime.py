"""Expand packaged Job templates without adding them to the installable graph."""

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from handoff._validation import mapping, objects, required_text
from handoff.models import Record
from handoff._validation import InventoryRefusal as Refusal
from ._references import resource_name


def runtime_identity(record: Record) -> tuple[str, str]:
    obj = record.manifest
    meta = mapping(obj.get("metadata"), "metadata")
    name = required_text(meta.get("name"), "name")
    try:
        namespace = resource_name(meta.get("namespace", record.namespace))
    except Refusal as exc:
        raise Refusal(
            "supply a literal namespace",
            location=f"{record.application}@{record.revision} {obj['kind']}/{name}",
        ) from exc
    return namespace, name


def runtime_jobs(
    records: list[Record], policy: dict[str, str], load: Callable[[str], Any]
) -> Iterator[Record]:
    """Expand the selected Control Plane package's mounted native Job templates."""
    for field in ("deployment", "namespaceEnv", "volume", "pathPrefix"):
        required_text(mapping(policy, "runtimeTemplates").get(field), field)
    maps = {
        runtime_identity(record): (record.revision, record.manifest)
        for record in records
        if record.manifest.get("kind") == "ConfigMap"
    }
    deployments = (r for r in records if r.manifest.get("kind") == "Deployment")
    for record in deployments:
        obj = record.manifest
        namespace, name = runtime_identity(record)
        if name != policy["deployment"]:
            continue
        app = record.application
        ns_for_jobs, volume = runtime_mount(app, obj, policy)
        key = (namespace, required_text(volume.get("name"), "name"))
        if key not in maps:
            raise Refusal("missing selected runtime ConfigMap")
        rev, cm = maps[key]
        for item in objects(volume.get("items"), "items"):
            path = required_text(item.get("path"), "item path")
            if not path.startswith(policy["pathPrefix"]):
                continue
            data = mapping(cm.get("data"), "runtime template data")
            name = required_text(item.get("key"), "template key")
            job = mapping(load(required_text(data.get(name), "job template")), "Job")
            if (job.get("apiVersion"), job.get("kind")) != ("batch/v1", "Job"):
                raise Refusal(
                    f"{app} revision {rev}: review unsupported runtime template"
                )
            mapping(job.get("metadata"), "job metadata")["generateName"] = (
                "registry-" + Path(path).stem + "-"
            )
            yield Record(app, rev, "run", ns_for_jobs, job)


def runtime_mount(
    app: str, obj: dict[str, Any], policy: dict[str, str]
) -> tuple[str, dict[str, Any]]:
    """Find the declared runtime ConfigMap mount and execution namespace."""
    spec = mapping(obj.get("spec"), "spec")
    template = mapping(spec.get("template"), "template")
    pod = mapping(template.get("spec"), "pod spec")
    env = [
        e
        for container in objects(pod.get("containers"), "containers")
        for e in objects(container.get("env", []), "env")
        if e.get("name") == policy["namespaceEnv"]
    ]
    volumes = [
        v
        for v in objects(pod.get("volumes"), "volumes")
        if v.get("name") == policy["volume"]
    ]
    if len(env) != 1 or not env[0].get("value") or len(volumes) != 1:
        raise Refusal(
            f"{app}: review runtime registry contract and execution namespace"
        )
    volume = mapping(volumes[0].get("configMap"), "runtime ConfigMap")
    return required_text(env[0].get("value"), "execution namespace"), volume
