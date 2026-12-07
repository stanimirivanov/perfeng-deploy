"""Describe the selected source materials, images and native inputs as CycloneDX."""

import re
from collections.abc import Iterator
from typing import Any

from handoff._validation import BundleRefusal, mapping, objects
from ._content import records

Doc = dict[str, Any]


def images(obj: Doc) -> Iterator[str]:
    spec = obj.get("spec", {})
    if obj["kind"] == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    if obj["kind"] in {
        "CronJob",
        "Job",
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "ReplicaSet",
    }:
        spec = spec["template"]["spec"]
    elif obj["kind"] != "Pod":
        return
    for field in ("containers", "initContainers", "ephemeralContainers"):
        for container in objects(spec.get(field, []), field):
            image = container.get("image")
            if not isinstance(image, str) or not re.fullmatch(
                r".+@sha256:[0-9a-f]{64}", image
            ):
                raise BundleRefusal(
                    "release SBOM requires an immutable container image"
                )
            yield image


def sbom(index: Doc, files: dict[str, bytes]) -> Doc:
    components: dict[str, Doc] = {}
    for app in index["applications"]:
        origin = f"{app['repository']}@{app['revision']}:{app['source']}"
        components[origin] = {
            "type": "application",
            "bom-ref": origin,
            "name": app["source"],
            "version": app["revision"],
            "externalReferences": [{"type": "vcs", "url": app["repository"]}],
        }
    for record in records(index, files):
        for image in images(record.manifest):
            name, checksum = image.rsplit("@sha256:", 1)
            components[image] = {
                "type": "container",
                "bom-ref": image,
                "name": name,
                "hashes": [{"alg": "SHA-256", "content": checksum}],
            }
    for row in index["members"]:
        if row["artifact"] == "installer":
            path = row["path"]
            components[path] = {
                "type": "file",
                "bom-ref": path,
                "name": path,
                "hashes": [{"alg": "SHA-256", "content": row["digest"][7:]}],
            }
    for name, reference in mapping(
        index.get("componentSboms", {}), "component SBOM references"
    ).items():
        if (
            name not in components
            or not isinstance(reference, str)
            or not re.fullmatch(
                r"oci://ghcr\.io/[a-z0-9._/-]+@sha256:[0-9a-f]{64}", reference
            )
        ):
            raise BundleRefusal(
                "component SBOM must bind selected material and an immutable evidence reference"
            )
        components[name].setdefault("externalReferences", []).append(
            {"type": "bom", "url": reference}
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [components[key] for key in sorted(components)],
    }
