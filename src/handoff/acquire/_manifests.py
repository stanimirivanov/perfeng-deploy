"""Validate the supported OCI manifests and the V2 release-config wire format."""

from typing import Any, NamedTuple
from handoff._oci import MANIFEST, SHA256, BUNDLE, reference
from handoff._validation import require
from handoff._formats import V2
from handoff.canonical_json import parse_json


class ObjectDigest(NamedTuple):
    digest: str
    size: int


class ManifestParts(NamedTuple):
    size: int
    config: ObjectDigest
    layer: ObjectDigest


def descriptor(
    item: Any, media: str, *, artifact_type: str | None = None
) -> ObjectDigest:
    fields = {"digest", "mediaType", "size", "annotations"}
    if artifact_type is not None:
        fields.add("artifactType")
    require(
        isinstance(item, dict)
        and set(item) <= fields
        and item.get("mediaType") == media
        and item.get("artifactType", artifact_type) == artifact_type,
        "unsupported OCI descriptor",
    )
    digest, size = item.get("digest"), item.get("size")
    require(
        isinstance(digest, str)
        and SHA256.fullmatch(digest)
        and type(size) is int
        and size >= 0,
        "invalid OCI descriptor",
    )
    return ObjectDigest(digest, size)


def parse_manifest(
    raw: bytes, config_type: str, layer_type: str, subject: ObjectDigest | None
) -> ManifestParts:
    doc = parse_json(raw)
    allowed = {
        "schemaVersion",
        "mediaType",
        "config",
        "layers",
        "annotations",
        "artifactType",
    }
    if subject is not None:
        allowed.add("subject")
        require(
            descriptor(doc.get("subject"), MANIFEST) == subject
            and doc.get("artifactType") == BUNDLE,
            "provenance subject or type mismatch",
        )
    require(
        set(doc) <= allowed
        and type(doc.get("schemaVersion")) is int
        and doc["schemaVersion"] == 2
        and doc.get("mediaType") == MANIFEST,
        "unsupported OCI manifest",
    )
    if "artifactType" in doc:
        require(
            doc["artifactType"] == (BUNDLE if subject else config_type),
            "unexpected artifact type",
        )
    require(
        isinstance(doc.get("layers"), list) and len(doc["layers"]) == 1,
        "expected one layer",
    )
    config = descriptor(
        doc.get("config"),
        config_type,
        artifact_type=BUNDLE if subject is not None else None,
    )
    layer = descriptor(doc["layers"][0], layer_type)
    return ManifestParts(len(raw), config, layer)


def argo_children(raw: bytes, package: str) -> tuple[str, str]:
    settings = parse_json(raw)
    require(
        set(settings) == {"format", "targetCapabilities", "workload", "enrollment"}
        and settings["format"] == V2
        and isinstance(settings["targetCapabilities"], list)
        and all(isinstance(cap, str) and cap for cap in settings["targetCapabilities"]),
        "unsupported release config",
    )
    w = reference(settings["workload"], package)
    e = reference(settings["enrollment"], package)
    return w, e
