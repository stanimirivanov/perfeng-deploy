"""Verify the offline content graph identified by a selected manifest digest."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from handoff._oci import (
    BUNDLE,
    CONFIG,
    EMPTY,
    LAYER,
    MANIFEST,
    REGISTRY,
    installed_packages,
    reference,
)
from handoff._oci_manifests import (
    ObjectDigest,
    argo_children,
    descriptor,
    parse_manifest,
)
from handoff._validation import BundleRefusal, mapping, objects
from handoff.canonical_json import encode, parse_json
from ._content import derive_handoff
from ._read import (
    LAYER_LIMIT,
    METADATA_LIMIT,
    blob,
    check,
    member,
    read_file,
    sha,
    unpack,
)
from ._sbom import sbom
from ._scope import Scope, content, manifest


Doc = dict[str, Any]


@dataclass(frozen=True)
class Inspected:
    handoff: Doc
    index: Doc
    root: Doc
    enrollment: dict[str, bytes]
    members: dict[str, bytes]


def selected(directory: Path, expected: str) -> bytes:
    raw = read_file(directory / "descriptor.json", METADATA_LIMIT, "descriptor")
    check(sha(raw) == expected, "descriptor digest mismatch")
    check(blob(directory, expected, METADATA_LIMIT) == raw, "descriptor blob mismatch")
    layout = parse_json(read_file(directory / "oci-layout", METADATA_LIMIT, "layout"))
    check(layout == {"imageLayoutVersion": "1.0.0"}, "invalid OCI layout")
    return raw


def check_roots(directory: Path, expected: tuple[str, str, str]) -> None:
    idx = parse_json(read_file(directory / "index.json", METADATA_LIMIT, "index"))
    entries = objects(idx.get("manifests"), "manifests")
    check(
        idx.get("schemaVersion") == 2 and len(entries) == len(expected),
        "invalid OCI layout index",
    )
    actual = {descriptor(entry, MANIFEST) for entry in entries}
    check(
        actual == {(d, len(blob(directory, d, METADATA_LIMIT))) for d in expected},
        "layout index differs from selected digest",
    )


def argo_layer(directory: Path, digest: str) -> dict[str, bytes]:
    raw = blob(directory, digest, METADATA_LIMIT)
    parts = parse_manifest(raw, EMPTY, LAYER, None)
    check(
        member(directory, parts.config, METADATA_LIMIT) == b"{}", "invalid Argo config"
    )
    return unpack(member(directory, parts.layer, LAYER_LIMIT))


def required(files: dict[str, bytes], path: str) -> bytes:
    if path not in files:
        raise BundleRefusal("missing installer file: " + path)
    return files.pop(path)


def verify_layout(
    layout_dir: Path,
    descriptor_digest: str,
    *,
    argo_repo: str,
    release_repo: str,
    enrollment_project: str = "perfeng-checkout-439",
) -> Doc:
    """Verify selected W, E and D and reproduce the indexed inventory offline.

    The caller supplies enrolled repository and project identities. A passed
    content check still requires independent provenance and Operations approval.
    """
    return inspected(
        layout_dir, descriptor_digest, argo_repo, release_repo, enrollment_project
    ).handoff


def verified_index(
    directory: Path, descriptor_digest: str, *, public: bool = False
) -> Doc:
    """Return the index verified under installed package and project enrollment."""
    return enrolled(directory, descriptor_digest, public=public).index


def verified_root(directory: Path, descriptor_digest: str) -> tuple[Doc, list[Doc]]:
    """Return the reviewed root and its desired objects from one verified layout."""
    layout = enrolled(directory, descriptor_digest)
    return layout.root, [parse_json(raw) for raw in layout.enrollment.values()]


def verified_checkout(
    directory: Path, release: str, proof: str
) -> tuple[Inspected, bytes]:
    """Verify the public release and return its subject-bound detached proof bytes."""
    package, _ = installed_packages(public=True)
    digest = reference(release, package)
    inspected_layout = enrolled(directory, digest, public=True)
    raw = blob(directory, reference(proof, package), METADATA_LIMIT)
    subject = ObjectDigest(digest, len(selected(directory, digest)))
    parts = parse_manifest(raw, EMPTY, BUNDLE, subject)
    check(
        member(directory, parts.config, METADATA_LIMIT) == b"{}", "invalid proof config"
    )
    return inspected_layout, member(directory, parts.layer, LAYER_LIMIT)


def enrolled(
    directory: Path, descriptor_digest: str, *, public: bool = False
) -> Inspected:
    release, argo = installed_packages(public=public)
    return inspected(
        directory,
        descriptor_digest,
        f"{REGISTRY}/{argo}",
        f"{REGISTRY}/{release}",
        "perfeng-checkout-439",
    )


def inspected(
    layout_dir: Path,
    descriptor_digest: str,
    argo_repo: str,
    release_repo: str,
    enrollment_project: str,
) -> Inspected:
    raw = selected(layout_dir, descriptor_digest)
    prefix = REGISTRY + "/"
    check(
        argo_repo.startswith(prefix)
        and release_repo.startswith(prefix)
        and release_repo != argo_repo,
        "invalid enrolled repositories",
    )
    parts = parse_manifest(raw, CONFIG, LAYER, None)
    config = member(layout_dir, parts.config, METADATA_LIMIT)
    w, e = argo_children(config, argo_repo.removeprefix(prefix))
    check_roots(layout_dir, (descriptor_digest, w, e))
    installer = unpack(member(layout_dir, parts.layer, LAYER_LIMIT))
    payload = required(installer, "payload.json")
    index = parse_json(payload)
    check(encode(index) == payload, "noncanonical payload index")
    mapping(index.get("runtimeTemplates"), "runtimeTemplates")
    target = mapping(index.get("target"), "target")
    check(
        target.get("apiVersions") == parse_json(config)["targetCapabilities"],
        "target capability mismatch",
    )
    root = manifest(required(installer, "root.json"))
    scope = Scope(index, root, enrollment_project, argo_repo)
    scope.application(root, e, "root")
    delivery = parse_json(required(installer, "delivery.json"))
    objects(delivery.get("inputs"), "delivery inputs")
    objects(delivery.get("contracts", []), "delivery contracts")
    stored = required(installer, "handoff.json")
    bom = required(installer, "sbom.json")
    layers = {
        "workload": argo_layer(layout_dir, w),
        "enrollment": argo_layer(layout_dir, e),
        "installer": installer,
    }
    files = content(scope, objects(index.get("members"), "members"), layers, w)
    reproduced = derive_handoff(index, files, delivery)
    check(
        stored == encode(reproduced),
        "published handoff differs from retained requirements",
    )
    check(
        bom == encode(sbom(index, files)), "release SBOM differs from retained content"
    )
    return Inspected(reproduced, index, root, layers["enrollment"], files)
