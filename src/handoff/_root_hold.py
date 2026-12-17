"""Render fail-closed admission for an Operations-selected checkout in pre-activation hold."""

import json
from copy import deepcopy
from typing import Any

from ._validation import require

Doc = dict[str, Any]
CONTROLLER = "system:serviceaccount:argocd:argocd-application-controller"
WRITER = "system:serviceaccount:argocd:checkout-writer"
CREATOR = "system:serviceaccount:argocd:checkout-root-creator"
ACTORS = [
    CONTROLLER,
    WRITER,
    *(
        "system:serviceaccount:argocd:" + n
        for n in ("checkout-installer", "checkout-v1")
    ),
]
API = "admissionregistration.k8s.io/v1"


def literal(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def cel_value(value: Any) -> str:
    """Preserve heterogeneous JSON object fields in CEL's homogeneous map type."""
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(
                f"{literal(key)}:dyn({cel_value(item)})" for key, item in value.items()
            )
            + "}"
        )
    if isinstance(value, list):
        return "[" + ",".join(cel_value(item) for item in value) + "]"
    return literal(value)


def policy(
    group: str, resource: str, names: list[str], match: str, allowed: str
) -> list[Doc]:
    name = "perfeng-checkout-hold-" + resource
    policy_spec = {
        "failurePolicy": "Fail",
        "matchConstraints": {
            "resourceRules": [
                {
                    "apiGroups": [group],
                    "apiVersions": ["*"],
                    "operations": ["CREATE", "UPDATE", "DELETE"],
                    "resources": [resource],
                }
            ]
        },
        "matchConditions": [
            {
                "name": "protected-identity-or-object",
                "expression": f"request.userInfo.username in {literal(ACTORS)} || request.name in {literal(names)} || ({match})",
            }
        ],
        "validations": [
            {
                "expression": "request.dryRun == true && request.operation == 'CREATE'",
                "message": "Checkout hold: persisted changes and non-create requests are closed.",
            },
            {
                "expression": "request.operation == 'DELETE' || (" + allowed + ")",
                "message": "Checkout hold: identity, name or desired "
                + resource
                + " differs.",
            },
        ],
    }
    return [
        {
            "apiVersion": API,
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": name},
            "spec": policy_spec,
        },
        {
            "apiVersion": API,
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": name},
            "spec": {"policyName": name, "validationActions": ["Deny"]},
        },
    ]


def root_project(root: Doc) -> Doc:
    """Derive the scope needed to install only the enrollment graph."""
    return {
        "sourceRepos": [root["spec"]["source"]["repoURL"]],
        "destinations": [root["spec"]["destination"]],
        "clusterResourceWhitelist": [{"group": "", "kind": "Namespace"}],
        "namespaceResourceWhitelist": [{"group": "argoproj.io", "kind": "Application"}],
    }


def root_hold(root: Doc, children: list[Doc], project: Doc, project_uid: str) -> Doc:
    """Bind the two admission policies to the reviewed root-only AppProject and graph."""
    require(
        project.get("metadata", {}).get("uid") == project_uid
        and project.get("spec") == root_project(root)
        and not project["metadata"].get("ownerReferences")
        and not project["metadata"].get("deletionTimestamp"),
        "root-only project enrollment mismatch",
    )
    apps = {root["metadata"]["name"]: root["spec"]}
    namespaces = []
    for child in children:
        name = child["metadata"]["name"]
        if child["kind"] == "Namespace":
            namespaces.append(name)
        else:
            require(child["kind"] == "Application", "unsupported root-managed kind")
            apps[name] = child["spec"]
    project_name = literal(root["spec"]["project"])
    selected = (
        "request.operation != 'DELETE' && ("
        + " || ".join(
            f"({v} != null && has({v}.spec) && has({v}.spec.project) && {v}.spec.project == {project_name})"
            for v in ("object", "oldObject")
        )
        + ")"
    )
    root_name = literal(root["metadata"]["name"])
    app_ok = (
        f"request.namespace == 'argocd' && !has(object.operation) && "
        f"request.userInfo.username == (object.metadata.name == {root_name} ? {literal(WRITER)} : {literal(CONTROLLER)}) && "
        f"object.metadata.name in {literal(list(apps))} && object.spec == {cel_value(apps)}[object.metadata.name]"
    )
    ns_ok = f"request.userInfo.username == {literal(CONTROLLER)} && object.metadata.name in {literal(namespaces)}"
    return {
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            *policy(
                "argoproj.io",
                "applications",
                list(apps),
                selected,
                app_ok,
            ),
            *policy("", "namespaces", namespaces, "false", ns_ok),
        ],
    }


def create_policy(hold: Doc, root: Doc, writer_uid: str) -> Doc:
    """Open one persisted CREATE within the already-bound Application hold."""
    candidate = deepcopy(hold)
    spec = candidate["spec"]
    name = literal(root["metadata"]["name"])
    selected = (
        f"request.userInfo.username == {literal(CREATOR)} || "
        f"(object != null && object.metadata.name == {name})"
    )
    spec["matchConditions"][0]["expression"] += f" || ({selected})"
    actor = f"request.userInfo.username == {literal(CREATOR)} && request.userInfo.uid == {literal(writer_uid)}"
    intended = (
        f"request.namespace == 'argocd' && !has(object.operation) && "
        f"object.metadata.name == {name} && object.spec == {cel_value(root['spec'])}"
    )
    metadata = " && ".join(
        [
            f"has(object.metadata.{key}) && object.metadata.{key} == {cel_value(root['metadata'][key])}"
            if root["metadata"].get(key)
            else f"(!has(object.metadata.{key}) || size(object.metadata.{key}) == 0)"
            for key in (
                "labels",
                "annotations",
                "finalizers",
                "ownerReferences",
                "generateName",
            )
        ]
    )
    spec["variables"] = [
        {
            "name": "approvedRootCreate",
            "expression": f"request.operation == 'CREATE' && request.dryRun == false && {actor} && {intended} && {metadata}",
        }
    ]
    for validation in spec["validations"]:
        validation["expression"] = (
            f"({validation['expression']}) || variables.approvedRootCreate"
        )
    return candidate
