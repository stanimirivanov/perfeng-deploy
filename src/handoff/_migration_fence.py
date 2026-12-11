"""Consume the enrolled dispatch ConfigMap for the single migration slot."""

import re

from ._migration_job import ACTOR, NAME, NAMESPACE
from ._migration_transport import write
from ._root_create import valid_uid
from ._root_hold import API, literal
from ._root_preview import Doc, Target
from ._stage_metadata import object_path
from ._validation import require
from .canonical_json import encode, parse_json
from .errors import Refused

FENCE = NAME + "-dispatch"
FENCE_PATH = object_path("ConfigMap", FENCE, NAMESPACE)
HOLD = "migration dispatch fence unavailable, changed or consumed; hold for independent investigation"
UNCERTAIN = (
    "migration dispatch fence was not acknowledged; hold for independent investigation"
)


def fence_manifest(request_digest: str) -> Doc:
    """Describe the value-free dispatch ConfigMap enrolled by Infrastructure."""
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": FENCE, "namespace": NAMESPACE},
        "immutable": False,
        "data": {"request-digest": request_digest},
    }


def fence_guards(manifest: Doc, writer_uid: str) -> list[Doc]:
    """Allow only the reviewed transition of the named ConfigMap to immutable."""
    return [
        {
            "apiVersion": API,
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": FENCE},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "resourceRules": [
                        {
                            "apiGroups": [""],
                            "apiVersions": ["v1"],
                            "resources": ["configmaps"],
                            "operations": ["CREATE", "UPDATE", "DELETE"],
                        }
                    ]
                },
                "matchConditions": [
                    {
                        "name": "migration-dispatch-configmap",
                        "expression": (
                            f"request.namespace == {literal(NAMESPACE)} && "
                            f"(request.name == {literal(FENCE)} || "
                            f"(object != null && object.metadata.name == {literal(FENCE)}) || "
                            f"(oldObject != null && oldObject.metadata.name == {literal(FENCE)}))"
                        ),
                    }
                ],
                "validations": [
                    {
                        "expression": (
                            "request.operation == 'UPDATE' && request.dryRun == false && "
                            f"request.userInfo.username == {literal(ACTOR)} && "
                            f"request.userInfo.uid == {literal(writer_uid)} && "
                            "has(oldObject.immutable) && !oldObject.immutable && "
                            "has(object.immutable) && object.immutable && "
                            f"oldObject.data == {literal(manifest['data'])} && "
                            "object.data == oldObject.data && !has(object.binaryData) && "
                            "!has(object.metadata.ownerReferences) && "
                            "!has(object.metadata.finalizers) && "
                            "!has(object.metadata.deletionTimestamp)"
                        ),
                        "message": "Migration dispatch requires the reviewed one-way update.",
                    }
                ],
            },
        },
        {
            "apiVersion": API,
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": FENCE},
            "spec": {"policyName": FENCE, "validationActions": ["Deny"]},
        },
    ]


def fence_pin(obj: object, manifest: Doc, *, consumed: bool) -> tuple[str, str] | None:
    if not isinstance(obj, dict) or not isinstance(obj.get("metadata"), dict):
        return None
    meta = obj["metadata"]
    uid, version = meta.get("uid"), meta.get("resourceVersion")
    if (
        obj.get("apiVersion") == "v1"
        and obj.get("kind") == "ConfigMap"
        and obj.get("immutable") is consumed
        and obj.get("data") == manifest["data"]
        and not obj.get("binaryData")
        and (meta.get("name"), meta.get("namespace")) == (FENCE, NAMESPACE)
        and not any(
            meta.get(key)
            for key in ("ownerReferences", "finalizers", "deletionTimestamp")
        )
        and isinstance(uid, str)
        and valid_uid(uid)
        and isinstance(version, str)
        and re.fullmatch(r"[1-9][0-9]*", version)
    ):
        return uid, version
    return None


def enrolled_fence(target: Target, manifest: Doc, approved: object) -> tuple[str, str]:
    """Verify the current ConfigMap against the reviewed unconsumed enrollment."""
    pin = fence_pin(approved, manifest, consumed=False)
    live = target.get("ConfigMap", FENCE, namespace=NAMESPACE)
    if pin is None or pin != fence_pin(live, manifest, consumed=False):
        raise Refused(HOLD)
    return pin


def consume_fence(writer: Target, manifest: Doc, pin: tuple[str, str]) -> None:
    """Make one conditional update and accept only its exact successor response."""
    uid, version = pin
    replacement = {
        **manifest,
        "immutable": True,
        "metadata": {**manifest["metadata"], "uid": uid, "resourceVersion": version},
    }
    code, body = write(writer, FENCE_PATH, encode(replacement), method="PUT")
    require(code == b"200", UNCERTAIN)
    try:
        successor = fence_pin(parse_json(body), manifest, consumed=True)
    except Refused as exc:
        raise Refused(UNCERTAIN) from exc
    require(
        successor is not None
        and successor[0] == uid
        and (len(successor[1]), successor[1]) > (len(version), version),
        UNCERTAIN,
    )
