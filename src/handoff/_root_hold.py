"""Render fail-closed admission for an Operations-selected checkout in pre-activation hold."""

import json
from typing import Any

from ._validation import require

Doc = dict[str, Any]
CONTROLLER = "system:serviceaccount:argocd:argocd-application-controller"
WRITER = "system:serviceaccount:argocd:checkout-writer"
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


def root_hold(root: Doc, children: list[Doc], project: Doc, project_uid: str) -> Doc:
    """Bind the two admission policies to the reviewed root-only AppProject and graph."""
    expected_project = {
        "sourceRepos": [root["spec"]["source"]["repoURL"]],
        "destinations": [root["spec"]["destination"]],
        "clusterResourceWhitelist": [{"group": "", "kind": "Namespace"}],
        "namespaceResourceWhitelist": [{"group": "argoproj.io", "kind": "Application"}],
    }
    require(
        project.get("metadata", {}).get("uid") == project_uid
        and project.get("spec") == expected_project,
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
