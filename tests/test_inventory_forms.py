"""Exercise the delivery contract for supported Kubernetes reference forms."""

import pytest
from handoff.inventory import build_inventory
from handoff.models import Record

NAME = "store.prod-1"
KEYS = ["A_B.pem", "ca.crt"]
POLICY = {"role": "Storage", "procedure": "Deliver credentials", "stage": "foundation"}


def inventory(kind, api, body, *, resource="Secret", namespace="work"):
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
    row = {"namespace": namespace, "kind": resource, "name": NAME, **POLICY}
    return build_inventory(
        {"target": "qualified"},
        [record],
        stages=["foundation", "workload"],
        classifications=[row],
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
    assert inventory("Pod", "v1", {"spec": spec}, resource=resource) == expected(
        "Pod",
        resource,
        KEYS[:1] if keyed else [],
        optional=True,
        whole=not keyed,
    )


@pytest.mark.parametrize(
    "kind,resource,projected",
    [
        ("secret", "Secret", False),
        ("configMap", "ConfigMap", False),
        ("secret", "Secret", True),
        ("configMap", "ConfigMap", True),
    ],
)
@pytest.mark.parametrize("keys", [None, [], KEYS])
def test_volume_delivery_form(kind, resource, projected, keys):
    field = "secretName" if kind == "secret" and not projected else "name"
    ref = {field: NAME, "optional": True}
    if keys is not None:
        ref["items"] = [
            {"key": key, "path": str(i)} for i, key in enumerate(reversed(keys))
        ]
    mount = {kind: ref}
    if projected:
        mount = {"projected": {"sources": [mount]}}
    spec = {"containers": [], "volumes": [{"name": "volume", **mount}]}
    assert inventory("Pod", "v1", {"spec": spec}, resource=resource) == expected(
        "Pod",
        resource,
        keys or [],
        optional=True,
        whole=keys is None,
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
        (
            "BackendTLSPolicy",
            "gateway.networking.k8s.io/v1alpha3",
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
        ),
    ],
)
def test_ingress_and_gateway_delivery(case):
    kind, api, spec, resource, keys, namespace = case
    handoff = expected(kind, resource, keys)
    handoff["requirements"][0]["namespace"] = namespace
    assert (
        inventory(kind, api, {"spec": spec}, resource=resource, namespace=namespace)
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
