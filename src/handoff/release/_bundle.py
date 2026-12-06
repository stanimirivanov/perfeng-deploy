"""Preserve, verify and compare immutable V1 directory bundles."""

import hashlib
import re
import yaml
from importlib.resources import files
from pathlib import Path
from dataclasses import dataclass
from typing import Any, NamedTuple
from handoff.canonical_json import encode, parse_json
from handoff._formats import V1
from handoff.inventory import build_inventory, compare_inventories, runtime_jobs
from handoff.models import Record, ReleaseInputs
from handoff._validation import (
    BundleRefusal as Refusal,
    mapping,
    objects,
    required_text,
    strings,
)

Doc = dict[str, Any]


@dataclass(frozen=True, slots=True)
class RetainedMember:
    path: str
    digest: str
    application: str
    revision: str
    stage: str
    namespace: str

    @classmethod
    def parse(cls, position: int, member: Doc) -> "RetainedMember":
        path = f"manifests/{position:04d}.json"
        if member.get("path") != path:
            raise Refusal("invalid retained manifest path")
        namespace = member.get("namespace")
        if not isinstance(namespace, str) or not namespace.strip():
            raise Refusal("expected a non-empty namespace", location=path)
        return cls(
            path,
            required_text(member.get("digest"), "digest"),
            required_text(member.get("application"), "application"),
            required_text(member.get("revision"), "revision"),
            required_text(member.get("stage"), "stage"),
            namespace,
        )


@dataclass(frozen=True, slots=True)
class PayloadIndex:
    members: list[RetainedMember]
    stages: list[str]
    applications: list[Doc]
    revision: str
    target: Doc
    runtime_templates: Doc | None

    @classmethod
    def parse(cls, value: Doc) -> "PayloadIndex":
        members = [
            RetainedMember.parse(i, member)
            for i, member in enumerate(objects(value.get("members"), "members"))
        ]
        runtime = (
            mapping(value["runtimeTemplates"], "runtimeTemplates")
            if "runtimeTemplates" in value
            else None
        )
        return cls(
            members,
            strings(value.get("stages"), "stages"),
            objects(value.get("applications"), "applications"),
            required_text(value.get("deployRevision"), "deployRevision"),
            mapping(value.get("target"), "target"),
            runtime,
        )


class Payload(NamedTuple):
    manifest_index: PayloadIndex
    deliveries: Doc
    records: list[Record]


class CheckedBundle(NamedTuple):
    stored: Doc
    payload: Payload
    payload_digest: str


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def retain_member(directory: Path, path: str, value: object) -> str:
    """Store the canonical bytes and return their content address."""
    data = encode(value)
    (directory / path).write_bytes(data)
    return digest(data)


def load_verified_json(directory: Path, path: str, expected: str) -> Doc:
    file = directory / path
    if not file.is_file() or file.is_symlink() or file.parent.is_symlink():
        raise Refusal(f"missing or invalid bundle member: {path}")
    data = file.read_bytes()
    if digest(data) != expected:
        raise Refusal(f"digest mismatch: {path}")
    return parse_json(data)


def ensure_publishable(obj: Doc) -> None:
    # Credentials are external release inputs. Never redact rendered workloads:
    # redaction would change the desired state being identified.
    if obj.get("kind") == "Secret" and (obj.get("data") or obj.get("stringData")):
        raise Refusal(
            "private Secret data must be supplied through the external handoff"
        )
    meta = mapping(obj.get("metadata"), "metadata")
    annotations = mapping(meta.get("annotations", {}), "annotations")
    if "kubectl.kubernetes.io/last-applied-configuration" in annotations:
        raise Refusal("remove last-applied snapshots before publication")


def retain(directory: Path, inputs: ReleaseInputs) -> str:
    """Retain selected inputs and derive obligations from their stored bytes."""
    (directory / "manifests").mkdir()
    members: list[Doc] = []
    for owner, records in (("argo", inputs.graph), ("installer", inputs.native)):
        for app, rev, stage, ns, obj in records:
            ensure_publishable(obj)
            path = f"manifests/{len(members):04d}.json"
            members.append(
                {
                    "application": app,
                    "revision": rev,
                    "stage": stage,
                    "namespace": ns,
                    "owner": owner,
                    "path": path,
                    "digest": retain_member(directory, path, obj),
                }
            )
    index = {
        "members": members,
        "applications": inputs.applications,
        "stages": inputs.selection["stages"],
        "target": inputs.selection["target"],
        "deployRevision": inputs.revision,
    }
    if "runtimeTemplates" in inputs.selection:
        index["runtimeTemplates"] = inputs.selection["runtimeTemplates"]
    descriptor = {
        "format": V1,
        "payload": retain_member(directory, "payload.json", index),
        "classification": retain_member(directory, "delivery.json", inputs.deliveries),
        "enrollment": retain_member(directory, "root.json", inputs.root),
    }
    handoff = derive(read_payload(directory, descriptor), descriptor["payload"])
    descriptor["handoff"] = retain_member(directory, "handoff.json", handoff)
    return retain_member(directory, "descriptor.json", descriptor)


def read_payload(directory: Path, descriptor: Doc) -> Payload:
    index = PayloadIndex.parse(
        load_verified_json(directory, "payload.json", descriptor["payload"])
    )
    deliveries = load_verified_json(
        directory, "delivery.json", descriptor["classification"]
    )
    load_verified_json(directory, "root.json", descriptor["enrollment"])
    objects(deliveries.get("inputs"), "inputs")
    objects(deliveries.get("contracts", []), "contracts")
    records = []
    for member in index.members:
        obj = load_verified_json(directory, member.path, member.digest)
        ensure_publishable(obj)
        records.append(
            Record(
                member.application, member.revision, member.stage, member.namespace, obj
            )
        )
    if {entry.name for entry in (directory / "manifests").iterdir()} != {
        Path(member.path).name for member in index.members
    }:
        raise Refusal("unexpected retained manifest")
    return Payload(index, deliveries, records)


def derive(payload: Payload, payload_digest: str) -> Doc:
    index, deliveries, records = payload
    # Runtime Jobs are templates inside the published ConfigMap. They are
    # inventory consumers, never independently installable bundle members.
    policy = index.runtime_templates
    if policy is None:
        policy = parse_json(
            files("handoff.inventory").joinpath("v1-runtime.json").read_bytes()
        )
    jobs = list(runtime_jobs(records, policy, yaml.safe_load))
    if index.runtime_templates is not None and not jobs:
        raise Refusal("selected runtime template policy produced no Jobs")
    all_records = [*records, *jobs]
    provenance = {
        "deployRevision": index.revision,
        "payloadDigest": payload_digest,
        "target": index.target,
    }
    handoff = build_inventory(
        provenance,
        all_records,
        stages=index.stages,
        classifications=deliveries["inputs"],
        contracts=deliveries.get("contracts", []),
    )
    handoff["applications"] = index.applications
    return dict(handoff)


def inspected(directory: Path, expected: str) -> CheckedBundle:
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", expected):
        raise Refusal("supply the expected sha256 descriptor digest")
    descriptor = load_verified_json(directory, "descriptor.json", expected)
    if descriptor.get("format") != V1 or set(descriptor) != {
        "format",
        "payload",
        "classification",
        "enrollment",
        "handoff",
    }:
        raise Refusal("unsupported release descriptor")
    if {p.name for p in directory.iterdir()} != {
        "descriptor.json",
        "payload.json",
        "delivery.json",
        "root.json",
        "manifests",
        "handoff.json",
    }:
        raise Refusal("unexpected bundle contents")
    stored = load_verified_json(directory, "handoff.json", descriptor["handoff"])
    payload = read_payload(directory, descriptor)
    return CheckedBundle(stored, payload, descriptor["payload"])


def verify(directory: Path, expected: str) -> Doc:
    """Verify every retained member and reproduce the V1 inventory offline.

    Args:
        directory: The retained publication directory.
        expected: Independently supplied SHA-256 descriptor digest.
    Returns:
        The verified operator handoff decoded from its published bytes.
    Raises:
        Refused: A member, digest, manifest or derived obligation is invalid.
    """
    stored, payload, payload_digest = inspected(directory, expected)
    if encode(derive(payload, payload_digest)) != encode(stored):
        raise Refusal("published handoff differs from the retained requirements")
    return stored


def compare(old: Path, old_digest: str, new: Path, new_digest: str) -> Doc:
    """Compare digest-verified published obligations without reproducing derivation."""
    return compare_inventories(
        inspected(old, old_digest).stored, inspected(new, new_digest).stored
    )
