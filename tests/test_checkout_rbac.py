"""Ensure that enrollment gives the ordinary installer neither writer nor sync authority."""

import json
from pathlib import Path

import yaml


def test_qualification_identities():
    directory = Path(__file__).resolve().parents[1] / "qualification/checkout-hold"
    resources = list(yaml.safe_load_all((directory / "access.yaml").read_text()))
    accounts = {"checkout-installer", "checkout-v1"}
    assert {
        r["metadata"]["name"] for r in resources if r["kind"] == "ServiceAccount"
    } == accounts | {"checkout-writer"}
    assert all(r["metadata"]["namespace"] == "argocd" for r in resources)
    role, binding = resources[-2:]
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
    config = json.loads((directory / "argocd-accounts.json").read_text())["data"]
    assert config == {"accounts." + name: "apiKey" for name in accounts}
    rules = json.loads((directory / "argocd-rbac.json").read_text())["data"][
        "policy.checkout-hold.csv"
    ].splitlines()
    assert set(rules) == {f"g, {name}, role:checkout-observer" for name in accounts} | {
        "p, role:checkout-observer, applications, get, perfeng-checkout-439/*, allow",
        *(
            f"p, role:checkout-observer, applications, {action}, *, deny"
            for action in ["sync", "override", "update"]
        ),
    }
