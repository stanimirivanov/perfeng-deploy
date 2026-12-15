"""Recognize the enrolled disposable writer policy before changing its Console arm."""

import json
import re

from ._scope import Document, need

NAME = "perfeng-checkout-439-console"
ACTOR = "system:serviceaccount:argocd:workload-sync"
DIGEST = r"sha256:[0-9a-f]{64}"


def operation(revision: str) -> dict[str, object]:
    return {"initiatedBy": {"username": ACTOR}, "sync": {"revision": revision}}


def _exact(revision: str) -> str:
    return "dyn(object.operation)==" + json.dumps(
        operation(revision), separators=(",", ":")
    )


def expression(base: str, uid: str, previous: str, target: str) -> str:
    return (
        f'(request.name!="{NAME}" && {_exact(base)}) || (request.name=="{NAME}"'
        f' && object.metadata.uid=="{uid}" && object.spec.source.targetRevision=="{target}"'
        f' && oldObject.status.operationState.phase=="Succeeded"'
        f' && oldObject.status.operationState.syncResult.revision=="{previous}" && {_exact(target)})'
    )


def next_guard(current: str, uid: str, previous: str, target: str) -> str:
    """Retain the other Applications' graph even across successive Console upgrades."""
    need(
        all(re.fullmatch(DIGEST, x) for x in (previous, target))
        and previous != target
        and re.fullmatch(r"[a-f0-9-]{36}", uid),
        "invalid Console transition identity",
    )
    pins = re.findall(DIGEST, current)
    need(pins, "unrecognized writer policy")
    base = pins[0]
    wanted = expression(base, uid, previous, target)
    if current != wanted and current != _exact(previous):
        need(
            len(pins) == 4 and current == expression(base, uid, pins[2], previous),
            "unexpected previous writer policy",
        )
    return wanted


def validate_policy(
    spec: Document, binding: Document, writer_uid: str, names: list[str]
) -> None:
    rule = dict(
        apiGroups=["argoproj.io"],
        apiVersions=["v1alpha1"],
        operations=["UPDATE"],
        resources=["applications"],
        scope="*",
    )
    need(
        binding == {"policyName": "workload-sync", "validationActions": ["Deny"]}
        and spec["failurePolicy"] == "Fail"
        and spec["matchConstraints"]
        == dict(
            matchPolicy="Equivalent",
            namespaceSelector={},
            objectSelector={},
            resourceRules=[rule],
        )
        and spec["matchConditions"]
        == [
            dict(
                name="scoped-writer", expression=f'request.userInfo.username=="{ACTOR}"'
            )
        ]
        and len(spec["validations"]) == 3
        and spec["validations"][0]["expression"]
        == f'request.userInfo.uid=="{writer_uid}" && request.namespace=="argocd" && request.name in {json.dumps(sorted(names))}'
        and spec["validations"][1]["expression"]
        == "object.spec==oldObject.spec && !has(oldObject.operation) && has(object.operation)",
        "disposable admission binding or writer constraints differ",
    )
