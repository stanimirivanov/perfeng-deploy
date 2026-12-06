"""Extract Secret and ConfigMap references from supported manifest kinds."""

import re
from dataclasses import replace
from collections.abc import Iterable, Iterator
from typing import Any
from handoff.models import Reference
from handoff._validation import InventoryRefusal, mapping, objects

Doc = dict[str, Any]


def literal(value: object, pattern: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise InventoryRefusal("supply a literal resource name or key")
    return value


def resource_name(value: object) -> str:
    return literal(value, r"[a-z0-9](?:[-.a-z0-9]*[a-z0-9])?")


def data_key(value: object) -> str:
    return literal(value, r"[-_.A-Za-z0-9]+")


def reference(
    kind: str,
    name: object,
    keys: Iterable[object] = (),
    *,
    optional: bool = False,
    whole: bool = False,
) -> Reference:
    if not isinstance(optional, bool):
        raise InventoryRefusal("specify boolean optionality")
    return Reference(
        None,
        kind,
        resource_name(name),
        tuple(sorted(data_key(k) for k in keys)),
        whole,
        optional,
    )


KINDS = {
    "secretKeyRef": "Secret",
    "configMapKeyRef": "ConfigMap",
    "secretRef": "Secret",
    "configMapRef": "ConfigMap",
    "secret": "Secret",
    "configMap": "ConfigMap",
}


def one_source(source: Doc, allowed: set[str]) -> tuple[str, Any]:
    if (
        not isinstance(source, dict)
        or len(source) != 1
        or next(iter(source)) not in allowed
    ):
        raise InventoryRefusal("review and register this reference form")
    kind, value = next(iter(source.items()))
    return kind, mapping(value, kind)


def mount_reference(kind: str, source: Doc, name_field: str) -> Reference:
    items = source.get("items")
    if items is not None and not isinstance(items, list):
        raise InventoryRefusal("supply a list of mounted keys")
    return reference(
        kind,
        source.get(name_field),
        [item.get("key") for item in objects(items or [], "items")],
        optional=source.get("optional", False),
        whole=items is None,
    )


def pod_references(spec: Doc) -> Iterator[Reference]:
    for image in objects(spec.get("imagePullSecrets", []), "imagePullSecrets"):
        yield reference("Secret", image.get("name"), whole=True)
    for container in [
        *objects(spec.get("initContainers", []), "initContainers"),
        *objects(spec.get("containers"), "containers"),
        *objects(spec.get("ephemeralContainers", []), "ephemeralContainers"),
    ]:
        for env in objects(container.get("env", []), "env"):
            if "valueFrom" in env:
                kind, ref = one_source(
                    env["valueFrom"],
                    {"secretKeyRef", "configMapKeyRef", "fieldRef", "resourceFieldRef"},
                )
                if kind in {"secretKeyRef", "configMapKeyRef"}:
                    yield reference(
                        KINDS[kind],
                        ref.get("name"),
                        [ref.get("key")],
                        optional=ref.get("optional", False),
                    )
        for env in objects(container.get("envFrom", []), "envFrom"):
            kind, ref = one_source(
                {k: v for k, v in env.items() if k != "prefix"},
                {"secretRef", "configMapRef"},
            )
            yield reference(
                KINDS[kind],
                ref.get("name"),
                whole=True,
                optional=ref.get("optional", False),
            )
    yield from volume_references(spec)


def gateway_reference(ref: Doc, *, kind: str, keys: list[str]) -> Reference:
    if ref.get("group", "") != "" or ref.get("kind", kind) != kind:
        raise InventoryRefusal("review the referenced resource kind and group")
    ns = resource_name(ref["namespace"]) if "namespace" in ref else None
    return replace(reference(kind, ref.get("name"), keys), namespace=ns)


def pod(doc: Doc) -> Iterable[Reference]:
    spec = mapping(doc.get("spec", {}), "spec")
    yield from pod_references(spec)


def workload(doc: Doc) -> Iterable[Reference]:
    spec = mapping(doc.get("spec", {}), "spec")
    yield from pod_references(
        mapping(mapping(spec.get("template"), "template").get("spec"), "pod spec")
    )


def service_account(doc: Doc) -> Iterable[Reference]:
    for ref in [
        *objects(doc.get("imagePullSecrets", []), "imagePullSecrets"),
        *objects(doc.get("secrets", []), "secrets"),
    ]:
        yield reference("Secret", ref.get("name"), whole=True)


def ingress(doc: Doc) -> Iterable[Reference]:
    spec = mapping(doc.get("spec", {}), "spec")
    if any(
        "resource" in backend
        for backend in [
            mapping(spec.get("defaultBackend", {}), "defaultBackend"),
            *(
                mapping(path.get("backend"), "backend")
                for rule in objects(spec.get("rules", []), "rules")
                for path in objects(
                    mapping(rule.get("http"), "ingress http").get("paths"), "paths"
                )
            ),
        ]
    ):
        raise InventoryRefusal("review the Ingress resource backend")
    for tls in objects(spec.get("tls", []), "tls"):
        if "secretName" in tls:
            yield reference("Secret", tls.get("secretName"), ["tls.crt", "tls.key"])


def gateway(doc: Doc) -> Iterable[Reference]:
    spec = mapping(doc.get("spec", {}), "spec")
    if "infrastructure" in spec or "tls" in spec:
        raise InventoryRefusal("review the Gateway parameters")
    for listener in objects(spec.get("listeners"), "listeners"):
        tls = mapping(listener.get("tls", {}), "listener TLS")
        if set(tls) - {"mode", "certificateRefs"}:
            raise InventoryRefusal("review unsupported listener TLS options")
        for ref in objects(tls.get("certificateRefs", []), "certificateRefs"):
            yield gateway_reference(ref, kind="Secret", keys=["tls.crt", "tls.key"])


def backend_tls(doc: Doc) -> Iterable[Reference]:
    spec = mapping(doc.get("spec", {}), "spec")
    validation = mapping(spec.get("validation"), "validation")
    if (
        set(validation)
        - {
            "hostname",
            "caCertificateRefs",
            "wellKnownCACertificates",
            "subjectAltNames",
        }
        or "options" in spec
    ):
        raise InventoryRefusal("review the backend trust configuration")
    for ref in objects(validation.get("caCertificateRefs", []), "caCertificateRefs"):
        yield gateway_reference(ref, kind="ConfigMap", keys=["ca.crt"])


def route(doc: Doc) -> Iterable[Reference]:
    spec = mapping(doc.get("spec", {}), "spec")
    for rule in objects(spec.get("rules"), "rules"):
        if rule.get("filters"):
            raise InventoryRefusal("review the HTTPRoute filter")
        for backend in objects(rule.get("backendRefs", []), "backendRefs"):
            if (
                backend.get("kind", "Service") != "Service"
                or backend.get("group", "")
                or backend.get("filters")
            ):
                raise InventoryRefusal("review the HTTPRoute backend")
    return ()


def passive(doc: Doc) -> Iterable[Reference]:
    return ()


def cilium(doc: Doc) -> Iterable[Reference]:
    spec = mapping(doc.get("spec", {}), "spec")

    def check_fields(node: object) -> None:
        if isinstance(node, dict):
            if set(node) & {
                "secret",
                "secrets",
                "terminatingTLS",
                "originatingTLS",
                "envoyConfig",
            }:
                raise InventoryRefusal("review Cilium policy TLS references")
            for child in node.values():
                check_fields(child)
        elif isinstance(node, list):
            for child in node:
                check_fields(child)

    check_fields(spec)
    check_fields(doc.get("specs", []))
    return ()


HANDLERS = {
    ("v1", "Pod"): pod,
    ("v1", "ServiceAccount"): service_account,
    **{("apps/v1", k): workload for k in ("Deployment", "StatefulSet", "DaemonSet")},
    ("batch/v1", "Job"): workload,
    ("networking.k8s.io/v1", "Ingress"): ingress,
    ("gateway.networking.k8s.io/v1", "Gateway"): gateway,
    **{
        ("gateway.networking.k8s.io/" + v, "BackendTLSPolicy"): backend_tls
        for v in ("v1", "v1alpha3")
    },
    ("gateway.networking.k8s.io/v1", "HTTPRoute"): route,
    ("cilium.io/v2", "CiliumNetworkPolicy"): cilium,
    **{("v1", k): passive for k in ("ConfigMap", "Secret", "Service", "Namespace")},
    ("networking.k8s.io/v1", "NetworkPolicy"): passive,
    **{
        ("rbac.authorization.k8s.io/v1", k): passive
        for k in ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding")
    },
    **{("argoproj.io/v1alpha1", k): passive for k in ("AppProject", "Application")},
}


def references(api: str, kind: str, doc: Doc) -> Iterable[Reference]:
    handler = HANDLERS.get((api, kind))
    if handler is None:
        raise InventoryRefusal(
            "register coverage for this API version and resource type"
        )
    return handler(doc)


def volume_references(spec: Doc) -> Iterator[Reference]:
    for volume in objects(spec.get("volumes", []), "volumes"):
        kind, src = one_source(
            {k: v for k, v in volume.items() if k != "name"},
            {
                "secret",
                "configMap",
                "projected",
                "emptyDir",
                "persistentVolumeClaim",
                "downwardAPI",
            },
        )
        if kind in {"secret", "configMap"}:
            yield mount_reference(
                KINDS[kind], src, "secretName" if kind == "secret" else "name"
            )
        if kind == "projected":
            for projection in objects(src.get("sources"), "sources"):
                kind, ref = one_source(
                    projection,
                    {"secret", "configMap", "serviceAccountToken", "downwardAPI"},
                )
                if kind in {"secret", "configMap"}:
                    yield mount_reference(KINDS[kind], ref, "name")
