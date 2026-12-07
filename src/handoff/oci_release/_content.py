"""Reproduce the handoff from the decoded, indexed OCI layer members."""

from typing import Any
import hashlib

import yaml

from handoff.canonical_json import encode, parse_json
from handoff.inventory import build_inventory, runtime_jobs
from handoff.models import Record

Doc = dict[str, Any]


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def records(index: Doc, files: dict[str, bytes]) -> list[Record]:
    selected = [
        Record(
            row["application"],
            row["revision"],
            row["stage"],
            row["namespace"],
            parse_json(files[row["path"]]),
        )
        for row in index["members"]
    ]
    return [
        *selected,
        *runtime_jobs(selected, index["runtimeTemplates"], yaml.safe_load),
    ]


def derive_handoff(index: Doc, files: dict[str, bytes], delivery: Doc) -> Doc:
    result = build_inventory(
        {
            "deployRevision": index["deployRevision"],
            "payloadDigest": digest(encode(index)),
            "target": index["target"],
        },
        records(index, files),
        stages=index["stages"],
        classifications=delivery["inputs"],
        contracts=delivery.get("contracts", []),
    )
    result["applications"] = index["applications"]
    return dict(result)
