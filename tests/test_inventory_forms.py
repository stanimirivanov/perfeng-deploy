"""Exercise the delivery contract for supported Kubernetes reference forms."""

import pytest
from handoff.inventory import build_inventory
from handoff.models import Record

NAME = "store.prod-1"
KEYS = ["A_B.pem", "ca.crt"]
POLICY = {"role": "Storage", "procedure": "Deliver credentials", "stage": "foundation"}


def nested(path, leaf):
    for part in reversed(path.split(".")):
        leaf = [leaf] if part == "*" else {part: leaf}
    return leaf


def inventory(kind, api, body, *, namespaced_kind=("work", "Secret"), contracts=()):
    record = Record(
        "service",
        "revision",
        "workload",
        "default",
        {
            "kind": kind,
            "apiVersion": api,
            "metadata": {"namespace": "work", "name": "reader"},
            **body,
        },
    )
    namespace, resource = namespaced_kind
    row = {"namespace": namespace, "kind": resource, "name": NAME, **POLICY}
    return build_inventory(
        {"target": "qualified"},
        [record],
        stages=["foundation", "workload"],
        classifications=[row],
        contracts=contracts,
    )


def expected(kind, resource, keys, *, optional=False, whole=False):
    use = dict(
        application="service",
        revision="revision",
        namespace="work",
        kind=kind,
        name="reader",
        stage="workload",
        keys=keys,
        optional=optional,
        wholeObject=whole,
    )
    row = dict(
        namespace="work",
        kind=resource,
        name=NAME,
        keys=keys,
        consumers=[use],
        optional=optional,
        wholeObject=whole,
        deadline="workload",
        **POLICY,
    )
    return dict(
        release={"target": "qualified"}, requirements=[row], controllerReadiness=[]
    )


@pytest.mark.parametrize(
    "role", ["containers", "initContainers", "ephemeralContainers"]
)
@pytest.mark.parametrize(
    "resource,keyed,field",
    [
        ("Secret", True, "secretKeyRef"),
        ("ConfigMap", True, "configMapKeyRef"),
        ("Secret", False, "secretRef"),
        ("ConfigMap", False, "configMapRef"),
    ],
)
def test_container_delivery_form(role, resource, keyed, field):
    reference = {"name": NAME, "optional": True}
    if keyed:
        reference["key"] = KEYS[0]
        container = {"env": [{"name": "FILE", "valueFrom": {field: reference}}]}
    else:
        container = {"envFrom": [{"prefix": "JOB_", field: reference}]}
    spec = {"containers": [], role: [container]}
    assert inventory(
        "Pod", "v1", {"spec": spec}, namespaced_kind=("work", resource)
    ) == expected(
        "Pod",
        resource,
        KEYS[:1] if keyed else [],
        optional=True,
        whole=not keyed,
    )


@pytest.mark.parametrize(
    "source",
    [("secret", "Secret"), ("configMap", "ConfigMap")],
)
@pytest.mark.parametrize("projected", [False, True])
@pytest.mark.parametrize("keys,whole", [(None, True), ([], True), (KEYS, False)])
@pytest.mark.parametrize("optional", [False, True])
def test_volume_delivery_form(source, projected, keys, whole, optional):
    kind, resource = source
    field = "secretName" if kind == "secret" and not projected else "name"
    ref = {field: NAME, "optional": optional}
    if keys is not None:
        ref["items"] = [
            {"key": key, "path": str(i)} for i, key in enumerate(reversed(keys))
        ]
    mount = {kind: ref}
    if projected:
        mount = {"projected": {"sources": [mount]}}
    spec = {"containers": [], "volumes": [{"name": "volume", **mount}]}
    contract = dict(
        application="service",
        revision="revision",
        namespace="work",
        kind=resource,
        name=NAME,
        keys=[*KEYS, "extra"],
    )
    assert inventory(
        "Pod",
        "v1",
        {"spec": spec},
        namespaced_kind=("work", resource),
        contracts=[contract],
    ) == expected(
        "Pod",
        resource,
        [*KEYS, "extra"] if whole else KEYS,
        optional=optional,
        whole=whole,
    )


@pytest.mark.parametrize("field", ["imagePullSecrets", "secrets"])
def test_account_delivery_forms(field):
    assert inventory("ServiceAccount", "v1", {field: [{"name": NAME}]}) == expected(
        "ServiceAccount",
        "Secret",
        [],
        whole=True,
    )


@pytest.mark.parametrize(
    "kind,api",
    [
        ("Pod", "v1"),
        ("Deployment", "apps/v1"),
        ("StatefulSet", "apps/v1"),
        ("DaemonSet", "apps/v1"),
        ("Job", "batch/v1"),
    ],
)
def test_registered_pod_specs_require_the_same_pull_secret(kind, api):
    spec = {"containers": [], "imagePullSecrets": [{"name": NAME}]}
    if kind != "Pod":
        spec = {"template": {"spec": spec}}
    assert inventory(kind, api, {"spec": spec}) == expected(
        kind, "Secret", [], whole=True
    )


@pytest.mark.parametrize("data_field", ["data", "binaryData"])
def test_configmap_literal_secret_name_key_satisfies_a_selected_consumer(data_field):
    config = Record(
        "service",
        "revision",
        "foundation",
        "work",
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": NAME},
            data_field: {"secretName": "ordinary-config-value"},
        },
    )
    pod = Record(
        "service",
        "revision",
        "workload",
        "work",
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "reader"},
            "spec": {
                "containers": [
                    {
                        "env": [
                            {
                                "valueFrom": {
                                    "configMapKeyRef": {
                                        "name": NAME,
                                        "key": "secretName",
                                    }
                                }
                            }
                        ]
                    }
                ]
            },
        },
    )
    assert build_inventory(
        {"target": "qualified"},
        [pod, config],
        stages=["foundation", "workload"],
        classifications=[],
    ) == {
        "release": {"target": "qualified"},
        "requirements": [],
        "controllerReadiness": [],
    }


@pytest.mark.parametrize(
    "kind,api,spec",
    [
        (
            "Deployment",
            "apps/v1",
            {
                "selector": {"matchLabels": {"secretName": "selector"}},
                "template": {"spec": {"containers": []}},
            },
        ),
        *(
            (
                "StatefulSet",
                "apps/v1",
                {
                    "template": {"spec": {"containers": []}},
                    "volumeClaimTemplates": [
                        {
                            "metadata": {
                                "labels": {"secretName": "claim"},
                                "annotations": {"secretName": "claim"},
                            },
                            "spec": {"selector": {"matchLabels": {label: "fast"}}},
                        }
                    ],
                },
            )
            for label in ("tier", "secretName")
        ),
        (
            "Pod",
            "v1",
            {
                "containers": [],
                "nodeSelector": {"secretName": "selector"},
                "overhead": {"secretName": "1"},
            },
        ),
        (
            "NetworkPolicy",
            "networking.k8s.io/v1",
            {
                "podSelector": {"matchLabels": {"secretName": "selector"}},
                "ingress": [
                    {
                        "from": [
                            {
                                "namespaceSelector": {
                                    "matchLabels": {"secretName": "peer"}
                                }
                            }
                        ]
                    }
                ],
                "egress": [
                    {
                        "to": [
                            {
                                "namespaceSelector": {
                                    "matchLabels": {"secretName": "ns"}
                                },
                                "podSelector": {"matchLabels": {"secretName": "peer"}},
                            }
                        ]
                    }
                ],
            },
        ),
        (
            "CiliumNetworkPolicy",
            "cilium.io/v2",
            {"endpointSelector": {"matchLabels": {"secretName": "selector"}}},
        ),
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            nested(
                "listeners.*.allowedRoutes.namespaces.selector.matchLabels",
                {"secretName": "route"},
            ),
        ),
        (
            "Application",
            "argoproj.io/v1alpha1",
            {
                "syncPolicy": {
                    "syncOptions": ["CreateNamespace=true"],
                    "managedNamespaceMetadata": {
                        "labels": {"secretName": "namespace"},
                        "annotations": {"secretName": "namespace"},
                    },
                },
            },
        ),
        *(
            (
                "Application",
                "argoproj.io/v1alpha1",
                nested(
                    path,
                    {
                        "commonLabels": {"secretName": "application"},
                        "commonAnnotations": {"secretName": "application"},
                    },
                ),
            )
            for path in ("source.kustomize", "sources.*.kustomize")
        ),
    ],
)
def test_literal_selector_and_resource_keys_require_no_delivery(kind, api, spec):
    assert inventory(kind, api, {"spec": spec}) == {
        "release": {"target": "qualified"},
        "requirements": [],
        "controllerReadiness": [],
    }


@pytest.mark.parametrize(
    "path",
    [
        "resources",
        "containers.*.resources",
        "initContainers.*.resources",
        "ephemeralContainers.*.resources",
        "topologySpreadConstraints.*.labelSelector.matchLabels",
        "affinity.podAffinity.requiredDuringSchedulingIgnoredDuringExecution.*.labelSelector.matchLabels",
        "affinity.podAntiAffinity.preferredDuringSchedulingIgnoredDuringExecution.*.podAffinityTerm.namespaceSelector.matchLabels",
    ],
)
def test_pod_scheduling_and_resource_maps_require_no_delivery(path):
    literals = {"secretName": "1"}
    values = (
        {"requests": literals, "limits": literals}
        if path.endswith("resources")
        else literals
    )
    spec = {"containers": [], **nested(path, values)}
    assert inventory("Pod", "v1", {"spec": spec}) == {
        "release": {"target": "qualified"},
        "requirements": [],
        "controllerReadiness": [],
    }


@pytest.mark.parametrize("section", ["spec", "specs"])
@pytest.mark.parametrize(
    "path",
    [
        "endpointSelector.matchLabels",
        "nodeSelector.matchLabels",
        "ingress.*.fromEndpoints.*.matchLabels",
        "egress.*.toEndpoints.*.matchLabels",
        "ingressDeny.*.fromNodes.*.matchLabels",
        "egressDeny.*.toRequires.*.matchLabels",
        "ingress.*.fromCIDRSet.*.cidrGroupSelector.matchLabels",
        "ingress.*.fromGroups.*.aws.labels",
        "egress.*.toServices.*.k8sServiceSelector.selector.matchLabels",
        "egressDeny.*.toServices.*.k8sServiceSelector.selector.matchLabels",
    ],
)
def test_cilium_selector_labels_can_use_reference_shaped_keys(section, path):
    policy = nested(path, {"secret": "selector", "secretName": "backend"})
    body = {section: policy if section == "spec" else [policy]}
    assert inventory("CiliumNetworkPolicy", "cilium.io/v2", body) == {
        "release": {"target": "qualified"},
        "requirements": [],
        "controllerReadiness": [],
    }


@pytest.mark.parametrize(
    "case",
    [
        (
            "Ingress",
            "networking.k8s.io/v1",
            {"tls": [{"secretName": NAME}]},
            "Secret",
            ["tls.crt", "tls.key"],
            "work",
        ),
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            {
                "listeners": [
                    {
                        "tls": {
                            "mode": "Terminate",
                            "certificateRefs": [
                                {
                                    "name": NAME,
                                    "group": "",
                                    "kind": "Secret",
                                    "namespace": "certs",
                                }
                            ],
                        }
                    }
                ]
            },
            "Secret",
            ["tls.crt", "tls.key"],
            "certs",
        ),
        *(
            (
                "BackendTLSPolicy",
                f"gateway.networking.k8s.io/{version}",
                {
                    "validation": {
                        "hostname": "svc",
                        "subjectAltNames": [],
                        "wellKnownCACertificates": "System",
                        "caCertificateRefs": [{"name": NAME}],
                    }
                },
                "ConfigMap",
                ["ca.crt"],
                "work",
            )
            for version in ("v1", "v1alpha3")
        ),
    ],
)
def test_ingress_and_gateway_delivery(case):
    kind, api, spec, resource, keys, namespace = case
    handoff = expected(kind, resource, keys)
    handoff["requirements"][0]["namespace"] = namespace
    assert (
        inventory(kind, api, {"spec": spec}, namespaced_kind=(namespace, resource))
        == handoff
    )


@pytest.mark.parametrize("field", ["fieldRef", "resourceFieldRef"])
def test_downward_environment_fields_require_no_delivery(field):
    spec = {"containers": [{"env": [{"valueFrom": {field: {}}}]}]}
    assert inventory("Pod", "v1", {"spec": spec})["requirements"] == []


@pytest.mark.parametrize(
    "mount",
    [
        {"emptyDir": {}},
        {"persistentVolumeClaim": {}},
        {"downwardAPI": {}},
        {"projected": {"sources": [{"serviceAccountToken": {}}, {"downwardAPI": {}}]}},
    ],
)
def test_nonsecret_volumes_require_no_external_input(mount):
    spec = {"containers": [], "volumes": [{"name": "volume", **mount}]}
    assert inventory("Pod", "v1", {"spec": spec})["requirements"] == []


@pytest.mark.parametrize("rule", [{"kind": "Service", "group": "", "filters": []}, {}])
def test_service_backend_requires_no_handoff(rule):
    body = {"spec": {"rules": [{"filters": [], "backendRefs": [rule]}]}}
    assert (
        inventory("HTTPRoute", "gateway.networking.k8s.io/v1", body)["requirements"]
        == []
    )


@pytest.mark.parametrize(
    "kind,api,body",
    [
        ("Ingress", "networking.k8s.io/v1", {}),
        (
            "Ingress",
            "networking.k8s.io/v1",
            {
                "spec": {
                    "rules": [
                        {"http": {"paths": [{"backend": {"service": {"name": "api"}}}]}}
                    ]
                }
            },
        ),
        (
            "Gateway",
            "gateway.networking.k8s.io/v1",
            {"spec": {"listeners": [{}, {"tls": {"mode": "Passthrough"}}]}},
        ),
        (
            "BackendTLSPolicy",
            "gateway.networking.k8s.io/v1",
            {"spec": {"validation": {"wellKnownCACertificates": "System"}}},
        ),
        ("HTTPRoute", "gateway.networking.k8s.io/v1", {"spec": {"rules": [{}]}}),
    ],
)
def test_routes_without_external_certificates_need_no_delivery(kind, api, body):
    assert inventory(kind, api, body)["requirements"] == []
