"""Expand packaged Job templates without adding them to the installable graph."""

from collections.abc import Iterator
from pathlib import Path
import yaml
from ..models import Record
from .._validation import InventoryRefusal as Refusal


def runtime_jobs(records: list[Record], policy: dict[str, str]) -> Iterator[Record]:
    """Expand the selected Control Plane package's mounted native Job templates."""
    maps = {
        (obj["metadata"].get("namespace", ns), obj["metadata"]["name"]): (rev, obj)
        for _, rev, _, ns, obj in records
        if obj["kind"] == "ConfigMap"
    }
    for app, _, _, ns, obj in records:
        if (
            obj["kind"] != "Deployment"
            or obj["metadata"]["name"] != policy["deployment"]
        ):
            continue
        pod = obj["spec"]["template"]["spec"]
        env = [
            e
            for container in pod["containers"]
            for e in container.get("env", [])
            if e["name"] == policy["namespaceEnv"]
        ]
        volumes = [v for v in pod["volumes"] if v["name"] == policy["volume"]]
        if len(env) != 1 or not env[0].get("value") or len(volumes) != 1:
            raise Refusal(
                f"{app}: review runtime registry contract and execution namespace"
            )
        volume = volumes[0]["configMap"]
        rev, cm = maps[(obj["metadata"].get("namespace", ns), volume["name"])]
        for item in volume["items"]:
            if not item["path"].startswith(policy["pathPrefix"]):
                continue
            job = yaml.safe_load(cm["data"][item["key"]])
            if (job["apiVersion"], job["kind"]) != ("batch/v1", "Job"):
                raise Refusal(
                    f"{app} revision {rev}: review unsupported runtime template"
                )
            job["metadata"]["generateName"] = (
                "registry-" + Path(item["path"]).stem + "-"
            )
            yield Record(app, rev, "run", env[0]["value"], job)
