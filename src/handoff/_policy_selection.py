"""Resolve the baseline's exact bytes from the verified mounted checkout registry."""

from dataclasses import dataclass
import re

import yaml

from ._root_preview import Doc, byte_digest
from ._validation import mapping, objects, required_text
from .canonical_json import parse_json
from .delivery.checkout import ApprovedCheckout
from .errors import Refused
from .inventory import runtime_mount


BUCKET = "perfeng-artifacts"
TEST_ID = "checkout-api"
REPORT_JOB = "jobs/reporting.yaml"
LIMIT = 1048576


def unique(values: list[Doc], label: str) -> Doc:
    if len(values) != 1:
        raise Refused(f"expected exactly one {label} in the retained checkout")
    return values[0]


@dataclass(frozen=True)
class Policy:
    """The selected byte stream and its recorded release and reporting identity."""

    content: bytes
    version: str
    name: str
    revision: str
    namespace: str
    registry: str
    registry_path: str
    report_endpoint: str

    @property
    def key(self) -> str:
        """Use the exact logical destination consumed by the packaged reporting Job."""
        return f"policies/{self.name}/{self.version}/performance-policy.json"

    def record(self) -> Doc:
        """Return the credential-free selection for the evidence package."""
        return {
            "testId": TEST_ID,
            "policyId": self.name,
            "policyVersion": self.version,
            "digest": byte_digest(self.content),
            "sizeBytes": len(self.content),
            "bucket": BUCKET,
            "key": self.key,
            "registryConfigMap": self.registry,
            "registryNamespace": self.namespace,
            "registryPath": self.registry_path,
            "packagingRevision": self.revision,
            "reportEndpoint": self.report_endpoint,
        }


@dataclass(frozen=True)
class RegistryMount:
    """The retained ConfigMap entries addressed by the actual mount paths."""

    data: Doc
    volume: Doc
    source: Doc
    namespace: str

    def text(self, path: str) -> str:
        """Resolve the selected mounted path to one ConfigMap data entry."""
        items = objects(self.volume.get("items"), "registry mount items")
        item = unique(
            [row for row in items if row.get("path") == path], "registry path"
        )
        key = required_text(item.get("key"), "registry key")
        return required_text(self.data.get(key), "registry bytes")


def mounted_registry(checked: ApprovedCheckout) -> RegistryMount:
    """Follow the released Deployment and mounted registry in its own Application."""
    runtime = mapping(checked.index.get("runtimeTemplates"), "runtime templates")
    members = [
        {**entry, "object": parse_json(checked.members[entry["path"]])}
        for entry in objects(checked.index.get("members"), "release members")
    ]
    deploy = unique(
        [
            member
            for member in members
            if member["object"]["kind"] == "Deployment"
            and member["object"]["metadata"]["name"] == runtime.get("deployment")
        ],
        "Control Plane deployment",
    )
    ns = deploy["object"]["metadata"].get("namespace", deploy["namespace"])
    _, volume = runtime_mount(deploy["application"], deploy["object"], runtime)
    registry = unique(
        [
            member
            for member in members
            if member["application"] == deploy["application"]
            and member["object"]["kind"] == "ConfigMap"
            and member["object"]["metadata"]["name"] == volume.get("name")
            and member["object"]["metadata"].get("namespace", member["namespace"]) == ns
        ],
        "mounted registry ConfigMap",
    )
    return RegistryMount(
        mapping(registry["object"].get("data"), "registry data"), volume, registry, ns
    )


def reporting_endpoint(registry: RegistryMount) -> str:
    """Identify the released reporting input route independently of the lab URL."""
    job = mapping(yaml.safe_load(registry.text(REPORT_JOB)), "reporting Job")
    pod = job["spec"]["template"]["spec"]
    container = unique(
        [
            item
            for item in objects(pod.get("initContainers"), "reporting init containers")
            if item.get("name") == "stage-inputs"
        ],
        "reporting input container",
    )
    endpoint = unique(
        [
            item
            for item in objects(container.get("env"), "reporting environment")
            if item.get("name") == "PERFENG_S3_ENDPOINT"
        ],
        "reporting input endpoint",
    )
    return required_text(endpoint.get("value"), "reporting input endpoint")


def selected_policy(checked: ApprovedCheckout) -> Policy:
    """Select the checkout baseline and preserve its original text encoding."""
    registry = mounted_registry(checked)
    entries = objects(
        parse_json(registry.text("registry.json").encode()).get("entries"),
        "registry entries",
    )
    entry = unique(
        [row for row in entries if row.get("testId") == TEST_ID],
        "baseline registry entry",
    )
    path = required_text(entry.get("policy"), "registered policy path")
    data = registry.text(path).encode("utf-8")
    if len(data) > LIMIT:
        raise Refused("selected policy exceeds reporting size bound")
    policy = parse_json(data)
    meta = mapping(policy.get("metadata"), "policy metadata")
    version = required_text(meta.get("version"), "policy version")
    if (policy.get("apiVersion"), policy.get("kind"), meta.get("name")) != (
        "performance.perfeng.io/v1",
        "PerformancePolicy",
        TEST_ID,
    ) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise Refused("review the retained checkout baseline policy identity")
    return Policy(
        data,
        version,
        TEST_ID,
        registry.source["revision"],
        registry.namespace,
        registry.volume["name"],
        path,
        reporting_endpoint(registry),
    )
