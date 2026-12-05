"""Portable, digest-addressed release data. Verification reads only the bundle."""

import hashlib
import json
import re
from pathlib import Path

from .inventory import build_inventory
from .render import Refusal, runtime_jobs


def encode(value):
    return (
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode()


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write(directory, path, value):
    data = encode(value)
    (directory / path).write_bytes(data)
    return digest(data)


def checked(directory, path, expected):
    file = directory / path
    if not file.is_file() or file.is_symlink() or file.parent.is_symlink():
        raise Refusal(f"missing or invalid bundle member: {path}")
    data = file.read_bytes()
    if digest(data) != expected:
        raise Refusal(f"digest mismatch: {path}")
    return json.loads(data)


def safe_manifest(obj):
    # Credentials are external release inputs. Never redact rendered workloads:
    # redaction would change the desired state being identified.
    if obj.get("kind") == "Secret" and (obj.get("data") or obj.get("stringData")):
        raise Refusal(
            "private Secret data must be supplied through the external handoff"
        )
    annotations = obj.get("metadata", {}).get("annotations", {})
    if "kubectl.kubernetes.io/last-applied-configuration" in annotations:
        raise Refusal("remove last-applied snapshots before publication")


def retain(
    directory, root, selection, deliveries, revision, graph, native, applications
):
    (directory / "manifests").mkdir()
    members = []
    for owner, records in (("argo", graph), ("installer", native)):
        for app, rev, stage, ns, obj in records:
            safe_manifest(obj)
            path = f"manifests/{len(members):04d}.json"
            members.append(
                {
                    "application": app,
                    "revision": rev,
                    "stage": stage,
                    "namespace": ns,
                    "owner": owner,
                    "path": path,
                    "digest": write(directory, path, obj),
                }
            )
    index = {
        "members": members,
        "applications": applications,
        "stages": selection["stages"],
        "target": selection["target"],
        "deployRevision": revision,
    }
    descriptor = {
        "format": "perfeng.release.v1",
        "payload": write(directory, "payload.json", index),
        "classification": write(directory, "delivery.json", deliveries),
        "enrollment": write(directory, "root.json", root),
    }
    handoff = derive(*read_payload(directory, descriptor), descriptor["payload"])
    descriptor["handoff"] = write(directory, "handoff.json", handoff)
    return write(directory, "descriptor.json", descriptor)


def read_payload(directory, descriptor):
    index = checked(directory, "payload.json", descriptor["payload"])
    deliveries = checked(directory, "delivery.json", descriptor["classification"])
    checked(directory, "root.json", descriptor["enrollment"])
    records = []
    for i, member in enumerate(index["members"]):
        path = f"manifests/{i:04d}.json"
        if member["path"] != path:
            raise Refusal("invalid retained manifest path")
        obj = checked(directory, path, member["digest"])
        safe_manifest(obj)
        records.append(
            (
                member["application"],
                member["revision"],
                member["stage"],
                member["namespace"],
                obj,
            )
        )
    if {p.name for p in (directory / "manifests").iterdir()} != {
        Path(m["path"]).name for m in index["members"]
    }:
        raise Refusal("unexpected retained manifest")
    return index, deliveries, records


def derive(index, deliveries, records, payload_digest):
    # Runtime Jobs are templates inside the published ConfigMap. They are
    # inventory consumers, never independently installable bundle members.
    records.extend(list(runtime_jobs(records)))
    provenance = {
        "deployRevision": index["deployRevision"],
        "payloadDigest": payload_digest,
        "target": index["target"],
    }
    handoff = build_inventory(
        provenance,
        records,
        stages=index["stages"],
        classifications=deliveries["inputs"],
        contracts=deliveries.get("contracts", []),
    )
    handoff["applications"] = index["applications"]
    return handoff


def verify(directory, expected, *, reproduce=True):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", expected):
        raise Refusal("supply the expected sha256 descriptor digest")
    descriptor = checked(directory, "descriptor.json", expected)
    if descriptor.get("format") != "perfeng.release.v1" or set(descriptor) != {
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
    stored = checked(directory, "handoff.json", descriptor["handoff"])
    payload = read_payload(directory, descriptor)
    if reproduce and encode(derive(*payload, descriptor["payload"])) != encode(stored):
        raise Refusal("published handoff differs from the retained requirements")
    return stored
