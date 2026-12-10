"""Render native admission for the one reviewed checkout root operation."""

from copy import deepcopy
from dataclasses import dataclass

from ._root_hold import CONTROLLER, CREATOR, cel_value, literal
from ._root_preview import Doc

SYNC_WRITER = "system:serviceaccount:argocd:checkout-root-sync"
TRACKING = "argocd.argoproj.io/tracking-id"


def tracking(root: Doc, member: Doc) -> str:
    """Return Argo's annotation tracking ID for an enrollment object."""
    meta = member["metadata"]
    group = member["apiVersion"].split("/")[0] if "/" in member["apiVersion"] else ""
    namespace = meta.get("namespace") or root["spec"]["destination"]["namespace"]
    return f"{root['metadata']['name']}:{group}/{member['kind']}:{namespace}/{meta['name']}"


def stable_root() -> str:
    """Protect the entire desired root and the ownership metadata at admission."""
    return " && ".join(
        ["object.spec == oldObject.spec"]
        + [
            f"(!has(object.metadata.{key}) && !has(oldObject.metadata.{key}) || "
            f"(has(object.metadata.{key}) && has(oldObject.metadata.{key}) && "
            f"object.metadata.{key} == oldObject.metadata.{key}))"
            for key in ("ownerReferences", "annotations", "labels", "finalizers")
        ]
    )


@dataclass(frozen=True)
class SyncAdmission:
    """The release graph and identity pinned by the reviewed native policies."""

    root: Doc
    members: list[Doc]
    operation: Doc
    root_uid: str
    writer_uid: str
    controller_uid: str

    def controller(self) -> str:
        return actor(CONTROLLER, self.controller_uid)

    def app_rule(self) -> str:
        name = self.root["metadata"]["name"]
        selected_root = f"object.metadata.name == {literal(name)} && object.metadata.uid == {literal(self.root_uid)}"
        children = {
            child["metadata"]["name"]: child["spec"]
            for child in self.members
            if child["kind"] == "Application"
        }
        writer = (
            f"{actor(SYNC_WRITER, self.writer_uid)} && ({selected_root}) && ({stable_root()})"
            " && !has(oldObject.operation) && (!has(oldObject.status) || !has(oldObject.status.operationState))"
            " && ((!has(object.status) && !has(oldObject.status)) || "
            "(has(object.status) && has(oldObject.status) && object.status == oldObject.status))"
            f" && has(object.operation) && object.operation == {cel_value(self.operation)}"
        )
        controller = (
            f"{self.controller()} && ({stable_root()}) && ("
            f"(({selected_root}) && ("
            "(!has(oldObject.operation) && !has(object.operation)) || "
            "(has(oldObject.operation) && has(object.operation) && object.operation == oldObject.operation) || "
            "(has(oldObject.operation) && !has(object.operation) && has(object.status.operationState) && "
            f"object.status.operationState.operation == {cel_value(self.operation)}))) || "
            f"(object.metadata.name in {literal(list(children))} && !has(object.operation)))"
        )
        create = (
            f"request.operation == 'CREATE' && {self.controller()} && !has(object.operation)"
            f" && object.metadata.name in {literal(list(children))} && object.spec == {cel_value(children)}[object.metadata.name]"
            f" && ({self.member_tracking('Application')})"
        )
        return f"request.namespace == 'argocd' && (({create}) || (request.operation == 'UPDATE' && (({writer}) || ({controller}))))"

    def member_tracking(self, kind: str) -> str:
        ids = {
            child["metadata"]["name"]: tracking(self.root, child)
            for child in self.members
            if child["kind"] == kind
        }
        return (
            f"object.metadata.name in {literal(list(ids))} && "
            f"has(object.metadata.annotations) && {literal(TRACKING)} in object.metadata.annotations && "
            f"object.metadata.annotations[{literal(TRACKING)}] == {literal(ids)}[object.metadata.name]"
        )

    def namespace_rule(self) -> str:
        return (
            f"request.operation == 'CREATE' && {self.controller()}"
            f" && ({self.member_tracking('Namespace')})"
        )


def actor(name: str, uid: str) -> str:
    """Bind the API-authenticated ServiceAccount name and UID."""
    return f"request.userInfo.username == {literal(name)} && request.userInfo.uid == {literal(uid)}"


def root_sync_policy(original: Doc, expression: str) -> Doc:
    """Replace the hold expression while retaining its Deny binding."""
    policy = deepcopy(original)
    spec = policy["spec"]
    spec.pop("variables", None)
    spec["matchConditions"][0]["expression"] += (
        f" || request.userInfo.username in {literal([SYNC_WRITER, CREATOR])}"
    )
    spec["validations"] = [
        {
            "expression": expression,
            "message": "Checkout root sync: scope or actor differs.",
        }
    ]
    return policy
