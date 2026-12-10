"""Ensure that enrollment gives the ordinary installer neither writer nor sync authority."""

import json
import yaml

from checkout_fixtures import CHECKOUT_ARGO_PATCHES, CHECKOUT_MANIFESTS


def test_qualification_identities():
    resources = list(
        yaml.safe_load_all((CHECKOUT_MANIFESTS / "access.yaml").read_text())
    )
    accounts = {"checkout-installer", "checkout-v1"}
    assert {
        r["metadata"]["name"] for r in resources if r["kind"] == "ServiceAccount"
    } == accounts | {"checkout-writer"}
    assert all(r["metadata"]["namespace"] == "argocd" for r in resources)
    role, binding = resources[-2:]
    create_metadata = {"name": "checkout-root-create", "namespace": "argocd"}
    assert (role["kind"], role["metadata"]) == ("Role", create_metadata)
    assert (binding["kind"], binding["metadata"]) == ("RoleBinding", create_metadata)
    assert binding["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": "checkout-root-create",
    }
    assert role["rules"] == [
        {
            "apiGroups": ["argoproj.io"],
            "resources": ["applications"],
            "verbs": ["create"],
        }
    ]
    assert binding["subjects"] == [
        {"kind": "ServiceAccount", "name": "checkout-writer", "namespace": "argocd"}
    ]
    config = json.loads((CHECKOUT_ARGO_PATCHES / "argocd-accounts.json").read_text())[
        "data"
    ]
    assert config == {"accounts." + name: "apiKey" for name in accounts}
    rules = json.loads((CHECKOUT_ARGO_PATCHES / "argocd-rbac.json").read_text())[
        "data"
    ]["policy.checkout-hold.csv"].splitlines()
    assert set(rules) == {f"g, {name}, role:checkout-observer" for name in accounts} | {
        "p, role:checkout-observer, applications, get, perfeng-checkout-439/*, allow",
        *(
            f"p, role:checkout-observer, applications, {action}, *, deny"
            for action in ["sync", "override", "update"]
        ),
    }


def test_sync_writer_grants_only_the_named_root_and_target_identity():
    account = yaml.safe_load((CHECKOUT_MANIFESTS / "root-sync-writer.yaml").read_text())
    assert account["kind"] == "ServiceAccount"
    assert account["metadata"] == {"name": "checkout-root-sync", "namespace": "argocd"}
    assert account["automountServiceAccountToken"] is False
    patch_role, patch_binding = yaml.safe_load_all(
        (CHECKOUT_MANIFESTS / "root-sync-grant.yaml").read_text()
    )
    identity_role, identity_binding = yaml.safe_load_all(
        (CHECKOUT_MANIFESTS / "root-sync-target-identity-read.yaml").read_text()
    )
    patch_metadata = {"name": "checkout-root-sync", "namespace": "argocd"}
    identity_metadata = {"name": "perfeng-checkout-root-sync-target"}
    assert (patch_role["kind"], patch_role["metadata"]) == ("Role", patch_metadata)
    assert (patch_binding["kind"], patch_binding["metadata"]) == (
        "RoleBinding",
        patch_metadata,
    )
    assert (identity_role["kind"], identity_role["metadata"]) == (
        "ClusterRole",
        identity_metadata,
    )
    assert (identity_binding["kind"], identity_binding["metadata"]) == (
        "ClusterRoleBinding",
        identity_metadata,
    )
    assert patch_role["rules"] == [
        {
            "apiGroups": ["argoproj.io"],
            "resources": ["applications"],
            "resourceNames": ["perfeng-checkout-439-root"],
            "verbs": ["get", "patch"],
        }
    ]
    assert identity_role["rules"] == [
        {
            "apiGroups": [""],
            "resources": ["namespaces"],
            "resourceNames": ["kube-system"],
            "verbs": ["get"],
        }
    ]
    for role, binding in (
        (patch_role, patch_binding),
        (identity_role, identity_binding),
    ):
        assert binding["subjects"] == [
            {"kind": "ServiceAccount", **account["metadata"]}
        ]
        assert binding["roleRef"] == {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": role["kind"],
            "name": role["metadata"]["name"],
        }
