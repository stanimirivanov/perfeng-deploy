"""Pin the location and remediation of unsupported Kubernetes fields."""

import pytest
from handoff import Refused
from handoff.errors import Code
from test_inventory_forms import NAME, inventory, nested


def check_refusal(kind, api, body, reason):
    with pytest.raises(Refused) as refused:
        inventory(kind, api, body)
    assert refused.value.code is Code.INVENTORY
    assert str(refused.value) == f"service@revision {kind}/reader: {reason}"


@pytest.mark.parametrize(
    "field", ["secret", "secrets", "terminatingTLS", "originatingTLS", "envoyConfig"]
)
@pytest.mark.parametrize("section", ["spec", "specs"])
def test_cilium_unhandled_credentials_identify_the_resource(section, field):
    nested = {"ingress": [{"toPorts": [{"rules": {field: {}}}]}]}
    body = {section: nested if section == "spec" else [nested]}
    check_refusal(
        "CiliumNetworkPolicy",
        "cilium.io/v2",
        body,
        "review Cilium policy TLS references",
    )


@pytest.mark.parametrize("section", ["spec", "specs"])
@pytest.mark.parametrize(
    "direction,field", [("egress", "secretRef"), ("ingress", "secretName")]
)
def test_cilium_unclaimed_reference_in_either_layout(section, direction, field):
    nested = {direction: [{"toPorts": [{"rules": {"matchLabels": {field: NAME}}}]}]}
    body = {section: nested if section == "spec" else [nested]}
    check_refusal(
        "CiliumNetworkPolicy",
        "cilium.io/v2",
        body,
        "review and register this reference form",
    )


@pytest.mark.parametrize(
    "kind, api, spec, reason",
    [
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            {"infrastructure": {}},
            "review the Gateway parameters",
        ),
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            {"tls": {}},
            "review the Gateway parameters",
        ),
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            {"listeners": [{"tls": {"unknown": 1}}]},
            "review unsupported listener TLS options",
        ),
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            {"listeners": [{"tls": {"certificateRefs": [{"group": "other"}]}}]},
            "review the referenced resource kind and group",
        ),
        (
            "BackendTLSPolicy",
            "gateway.networking.k8s.io/v1",
            {"validation": {"unknown": []}},
            "review the backend trust configuration",
        ),
        (
            "HTTPRoute",
            "gateway.networking.k8s.io/v1",
            {"rules": [{"filters": ["extension"]}]},
            "review the HTTPRoute filter",
        ),
        *(
            (
                "HTTPRoute",
                "gateway.networking.k8s.io/v1",
                {"rules": [{"backendRefs": [backend]}]},
                "review the HTTPRoute backend",
            )
            for backend in [
                {"group": "extension"},
                {"kind": "Extension"},
                {"filters": ["extension"]},
            ]
        ),
        *(
            (
                "Ingress",
                "networking.k8s.io/v1",
                spec,
                "review the Ingress resource backend",
            )
            for spec in [
                {"defaultBackend": {"resource": {}}},
                {"rules": [{"http": {"paths": [{"backend": {"resource": {}}}]}}]},
            ]
        ),
        (
            "Other",
            "apps/v1",
            {},
            "register coverage for this API version and resource type",
        ),
    ],
)
def test_first_unhandled_reference_explains_required_review(kind, api, spec, reason):
    check_refusal(kind, api, {"spec": spec}, reason)


@pytest.mark.parametrize(
    "kind,api,path",
    [
        ("StatefulSet", "apps/v1", "volumeClaimTemplates.*.labels"),
        ("StatefulSet", "apps/v1", "volumeClaimTemplates.*.spec.selector"),
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            "listeners.*.allowedRoutes.selector.matchLabels",
        ),
        ("Application", "argoproj.io/v1alpha1", "source.commonLabels"),
        ("Application", "argoproj.io/v1alpha1", "managedNamespaceMetadata.labels"),
        ("NetworkPolicy", "networking.k8s.io/v1", "egress.*.to.*.podSelector.labels"),
        ("Pod", "v1", "containers.*.resources.unreviewed"),
    ],
)
def test_similar_wrapper_outside_owning_field_does_not_hide_references(kind, api, path):
    spec = {"template": {"spec": {"containers": []}}} if kind == "StatefulSet" else {}
    spec.update(nested(path, {"secretName": NAME}))
    check_refusal(kind, api, {"spec": spec}, "review and register this reference form")


@pytest.mark.parametrize(
    "spec",
    [
        {"containers": [], "secretName": "synthetic-private-value"},
        {"containers": [{"env": [{"secretRef": {"name": "synthetic-private-value"}}]}]},
        {
            "containers": [],
            "volumes": [
                {
                    "name": "volume",
                    "secret": {
                        "secretName": NAME,
                        "configMapRef": {"name": "synthetic-private-value"},
                    },
                }
            ],
        },
        {
            "containers": [],
            "inherited": {"nodePublishSecretRef": "synthetic-private-value"},
        },
        {"containers": [], "data": {"secretName": "synthetic-private-value"}},
    ],
)
def test_unclaimed_reference_in_pod_spec_has_a_safe_located_refusal(spec):
    check_refusal(
        "Pod",
        "v1",
        {"spec": spec},
        "review and register this reference form",
    )


def test_alias_does_not_claim_a_reference_in_another_location():
    alias = {"secretName": NAME}
    spec = {
        "containers": [],
        "volumes": [{"name": "volume", "secret": alias}],
        "unreviewed": alias,
    }
    check_refusal(
        "Pod", "v1", {"spec": spec}, "review and register this reference form"
    )


@pytest.mark.parametrize("cycle", [{}, []])
def test_cyclic_manifest_structure_has_a_located_refusal(cycle):
    if isinstance(cycle, dict):
        cycle["self"] = cycle
    else:
        cycle.append(cycle)
    check_refusal(
        "Pod",
        "v1",
        {"spec": {"containers": [], "cycle": cycle}},
        "remove cyclic or overly nested manifest structures",
    )


@pytest.mark.parametrize(
    "kind,api",
    [("Pod", "apps/v1"), ("Deployment", "apps/v1beta2"), ("CronJob", "batch/v1")],
)
def test_unsupported_resource_registry_entries_have_located_refusals(kind, api):
    check_refusal(
        kind, api, {}, "register coverage for this API version and resource type"
    )


@pytest.mark.parametrize(
    "kind,api,fields",
    [
        (
            "Pod",
            "v1",
            [
                ("spec", "object for spec"),
                ("spec.containers", "objects for containers"),
                ("spec.initContainers", "objects for initContainers"),
                ("spec.ephemeralContainers", "objects for ephemeralContainers"),
                ("spec.imagePullSecrets", "objects for imagePullSecrets"),
                ("spec.containers.*.env", "objects for env"),
                ("spec.containers.*.envFrom", "objects for envFrom"),
            ],
        ),
        (
            "Deployment",
            "apps/v1",
            [
                ("spec", "object for spec"),
                ("spec.template", "object for template"),
                ("spec.template.spec", "object for pod spec"),
            ],
        ),
        (
            "ServiceAccount",
            "v1",
            [
                ("imagePullSecrets", "objects for imagePullSecrets"),
                ("secrets", "objects for secrets"),
            ],
        ),
        (
            "Ingress",
            "networking.k8s.io/v1",
            [
                ("spec", "object for spec"),
                ("spec.defaultBackend", "object for defaultBackend"),
                ("spec.rules", "objects for rules"),
                ("spec.rules.*.http", "object for ingress http"),
                ("spec.rules.*.http.paths", "objects for paths"),
                ("spec.rules.*.http.paths.*.backend", "object for backend"),
                ("spec.tls", "objects for tls"),
            ],
        ),
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            [
                ("spec", "object for spec"),
                ("spec.listeners", "objects for listeners"),
                ("spec.listeners.*.tls", "object for listener TLS"),
                ("spec.listeners.*.tls.certificateRefs", "objects for certificateRefs"),
            ],
        ),
        (
            "BackendTLSPolicy",
            "gateway.networking.k8s.io/v1",
            [
                ("spec", "object for spec"),
                ("spec.validation", "object for validation"),
                ("spec.validation.caCertificateRefs", "objects for caCertificateRefs"),
            ],
        ),
        (
            "HTTPRoute",
            "gateway.networking.k8s.io/v1",
            [
                ("spec", "object for spec"),
                ("spec.rules", "objects for rules"),
                ("spec.rules.*.backendRefs", "objects for backendRefs"),
            ],
        ),
        (
            "CiliumNetworkPolicy",
            "cilium.io/v2",
            [
                ("spec", "object for spec"),
                ("specs", "objects for specs"),
                ("specs.*", "objects for specs"),
            ],
        ),
    ],
)
def test_malformed_resource_identifies_each_invalid_field(kind, api, fields):
    for path, error in fields:
        body = nested(path, leaf=False)
        if kind == "Pod" and isinstance(body["spec"], dict):
            body["spec"].setdefault("containers", [])
        check_refusal(kind, api, body, "expected " + error)


@pytest.mark.parametrize(
    "path,value,reason",
    [
        ("volumes", {}, "expected objects for volumes"),
        ("volumes.*.secret.items", 1, "supply a list of mounted keys"),
        ("volumes.*.secret.items", [0], "expected objects for items"),
        ("volumes.*.projected.sources", None, "expected objects for sources"),
        (
            "volumes.*.projected.sources.*.other",
            {},
            "review and register this reference form",
        ),
        ("volumes.*.secret", False, "expected object for secret"),
        ("containers.*.env.*.valueFrom", {}, "review and register this reference form"),
        (
            "containers.*.env.*.valueFrom",
            {"secretKeyRef": {}, "fieldRef": {}},
            "review and register this reference form",
        ),
        (
            "containers.*.env.*.valueFrom",
            {"secretKeyRef": {"name": NAME, "key": "x"}, "": {}},
            "review and register this reference form",
        ),
        (
            "containers.*.env.*.valueFrom.secretKeyRef",
            {"name": NAME, "key": "x", "optional": 1},
            "specify boolean optionality",
        ),
        (
            "containers.*.env.*.valueFrom.configMapKeyRef",
            {"name": NAME, "key": "a/b"},
            "supply a literal resource name or key",
        ),
        ("imagePullSecrets.*.name", "a-", "supply a literal resource name or key"),
    ],
)
def test_malformed_pod_reference_refuses_the_first_unaccounted_field(
    path, value, reason
):
    check_refusal(
        "Pod", "v1", {"spec": {"containers": [], **nested(path, value)}}, reason
    )


@pytest.mark.parametrize(
    "kind,api,body",
    [
        ("Pod", "v1", {}),
        ("Deployment", "apps/v1", {}),
        ("Gateway", "gateway.networking.k8s.io/v1", {}),
        ("BackendTLSPolicy", "gateway.networking.k8s.io/v1", {}),
        ("HTTPRoute", "gateway.networking.k8s.io/v1", {}),
    ],
)
def test_missing_required_resource_fields_identify_first_obligation(kind, api, body):
    reason = {
        "Pod": "expected objects for containers",
        "Deployment": "expected object for template",
        "Gateway": "expected objects for listeners",
        "BackendTLSPolicy": "expected object for validation",
        "HTTPRoute": "expected objects for rules",
    }[kind]
    check_refusal(kind, api, body, reason)


def test_gateway_refuses_nonsecret_certificate_even_with_valid_name():
    ref = {"group": "", "kind": "ConfigMap", "name": NAME}
    body = {"spec": {"listeners": [{"tls": {"certificateRefs": [ref]}}]}}
    check_refusal(
        "Gateway",
        "gateway.networking.k8s.io/v1",
        body,
        "review the referenced resource kind and group",
    )
