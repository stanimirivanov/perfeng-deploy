"""Extract Secret and ConfigMap references from supported manifest kinds."""

import re
from collections import Counter
from dataclasses import replace
from collections.abc import Callable, Iterable, Iterator
from functools import partial
from typing import Any
from handoff.models import Reference
from handoff._validation import InventoryRefusal, mapping, objects

Doc = dict[str, Any]
Path = tuple[str, ...]

REFERENCE_FIELD = re.compile(
    r"envFrom|valueFrom|[A-Za-z]*[Cc]ertificateRefs?"
    r"|[A-Za-z]*(?:[Ss]ecret|[Cc]onfigMap)(?:s|Names?|(?:Key)?Refs?)?"
)
CONTAINERS = ("initContainers", "containers", "ephemeralContainers")
POD_LITERAL_MAPS = (
    ("nodeSelector",),
    ("overhead",),
    ("topologySpreadConstraints", "labelSelector", "matchLabels"),
    *(
        (*container, "resources", quantity)
        for container in ((), *((section,) for section in CONTAINERS))
        for quantity in ("requests", "limits")
    ),
    *(
        ("affinity", affinity, *term, selector, "matchLabels")
        for affinity in ("podAffinity", "podAntiAffinity")
        for term in (
            ("requiredDuringSchedulingIgnoredDuringExecution",),
            ("preferredDuringSchedulingIgnoredDuringExecution", "podAffinityTerm"),
        )
        for selector in ("labelSelector", "namespaceSelector")
    ),
)
NETWORK_POLICY_LITERAL_MAPS = (
    ("spec", "podSelector", "matchLabels"),
    *(
        ("spec", direction, peers, selector, "matchLabels")
        for direction, peers in (("ingress", "from"), ("egress", "to"))
        for selector in ("namespaceSelector", "podSelector")
    ),
)
CILIUM_LITERAL_MAPS = (
    ("endpointSelector", "matchLabels"),
    ("nodeSelector", "matchLabels"),
    ("egress", "toServices", "k8sServiceSelector", "selector", "matchLabels"),
    ("egressDeny", "toServices", "k8sServiceSelector", "selector", "matchLabels"),
    *(
        (rule, prefix + selector, *fields)
        for direction, prefix in (("ingress", "from"), ("egress", "to"))
        for rule in (direction, direction + "Deny")
        for selector, *fields in (
            ("Endpoints", "matchLabels"),
            ("Nodes", "matchLabels"),
            ("Requires", "matchLabels"),
            ("CIDRSet", "cidrGroupSelector", "matchLabels"),
            ("Groups", "aws", "labels"),
        )
    ),
)


class Coverage:
    """Account for fields interpreted by the selected resource handler."""

    def __init__(self) -> None:
        self.claimed: Counter[tuple[int, str]] = Counter()
        self.opaque: set[Path] = {("metadata", "annotations"), ("metadata", "labels")}
        self.refusals: dict[tuple[str, str], str] = {}

    def read(self, obj: Doc, field: str, default: Any = None) -> Any:
        self.claimed[id(obj), field] += 1
        return obj.get(field, default)

    def _check_reference(self, obj: Doc, path: Path) -> None:
        key = path[-1]
        if reason := self.refusals.get((path[0], key)):
            raise InventoryRefusal(reason)
        if REFERENCE_FIELD.fullmatch(key):
            claim = (id(obj), key)
            if not self.claimed[claim]:
                raise InventoryRefusal("review and register this reference form")
            self.claimed[claim] -= 1

    def check(self, node: object, path: Path = ()) -> None:
        if isinstance(node, list):
            for item in node:
                self.check(item, path)
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            if not isinstance(key, str):
                raise InventoryRefusal("use string manifest field names")
            field = (*path, key)
            if field in self.opaque:
                continue
            self._check_reference(node, field)
            self.check(value, field)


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


KEYED_ENV = {
    "secretKeyRef": "Secret",
    "configMapKeyRef": "ConfigMap",
}
WHOLE_ENV = {
    "secretRef": "Secret",
    "configMapRef": "ConfigMap",
}
MOUNTS = {
    "secret": "Secret",
    "configMap": "ConfigMap",
}


def one_source(
    source: object, coverage: Coverage, allowed: set[str], extra: str | None = None
) -> tuple[str, Doc]:
    if isinstance(source, dict):
        fields = source.keys() - {extra} if extra is not None else source.keys()
        if len(fields) == 1 and fields <= allowed:
            field = next(iter(fields))
            return field, mapping(coverage.read(source, field), field)
    raise InventoryRefusal("review and register this reference form")


def mount_reference(kind: str, source: Doc, name: object) -> Reference:
    items = source.get("items")
    if items is not None and not isinstance(items, list):
        raise InventoryRefusal("supply a list of mounted keys")
    return reference(
        kind,
        name,
        [item.get("key") for item in objects(items or [], "items")],
        optional=source.get("optional", False),
        whole=not items,
    )


def named_secrets(obj: Doc, coverage: Coverage, field: str) -> Iterator[Reference]:
    for ref in objects(coverage.read(obj, field, []), field):
        yield reference("Secret", ref.get("name"), whole=True)


def pod(
    doc: Doc,
    coverage: Coverage,
    *,
    template: tuple[tuple[str, str], ...] = (),
    opaque: tuple[Path, ...] = (),
) -> Iterator[Reference]:
    spec = mapping(doc.get("spec", {}), "spec")
    for field, label in template:
        spec = mapping(spec.get(field), label)
    if template:
        coverage.opaque.update(
            {
                ("spec", "selector", "matchLabels"),
                ("spec", "template", "metadata", "annotations"),
                ("spec", "template", "metadata", "labels"),
            }
        )
    path = ("spec", *(field for field, _ in template))
    coverage.opaque.update(opaque)
    coverage.opaque.update((*path, *field) for field in POD_LITERAL_MAPS)
    yield from named_secrets(spec, coverage, "imagePullSecrets")
    container_lists = [
        objects(spec.get(field, None if field == "containers" else []), field)
        for field in CONTAINERS
    ]
    for container_list in container_lists:
        for container in container_list:
            yield from environment_references(container, coverage)
    yield from volume_references(spec, coverage)


def environment_references(container: Doc, coverage: Coverage) -> Iterator[Reference]:
    for env in objects(container.get("env", []), "env"):
        if "valueFrom" in env:
            field, ref = one_source(
                coverage.read(env, "valueFrom"),
                coverage,
                KEYED_ENV.keys() | {"fieldRef", "resourceFieldRef"},
            )
            if field in KEYED_ENV:
                yield env_reference(KEYED_ENV[field], ref, [ref.get("key")])
    for env in objects(coverage.read(container, "envFrom", []), "envFrom"):
        field, ref = one_source(env, coverage, set(WHOLE_ENV), "prefix")
        yield env_reference(WHOLE_ENV[field], ref, [], whole=True)


def env_reference(
    kind: str, ref: Doc, keys: list[object], *, whole: bool = False
) -> Reference:
    return reference(
        kind, ref.get("name"), keys, whole=whole, optional=ref.get("optional", False)
    )


def gateway_reference(ref: Doc, *, kind: str, keys: list[str]) -> Reference:
    if ref.get("group", "") != "" or ref.get("kind", kind) != kind:
        raise InventoryRefusal("review the referenced resource kind and group")
    ns = resource_name(ref["namespace"]) if "namespace" in ref else None
    return replace(reference(kind, ref.get("name"), keys), namespace=ns)


def service_account(doc: Doc, coverage: Coverage) -> Iterable[Reference]:
    for field in ("imagePullSecrets", "secrets"):
        yield from named_secrets(doc, coverage, field)


def ingress(doc: Doc, coverage: Coverage) -> Iterable[Reference]:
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
            yield reference(
                "Secret", coverage.read(tls, "secretName"), ["tls.crt", "tls.key"]
            )


def gateway(doc: Doc, coverage: Coverage) -> Iterable[Reference]:
    spec = mapping(doc.get("spec", {}), "spec")
    if "infrastructure" in spec or "tls" in spec:
        raise InventoryRefusal("review the Gateway parameters")
    coverage.opaque.add(
        ("spec", "listeners", "allowedRoutes", "namespaces", "selector", "matchLabels")
    )
    for listener in objects(spec.get("listeners"), "listeners"):
        tls = mapping(listener.get("tls", {}), "listener TLS")
        if set(tls) - {"mode", "certificateRefs"}:
            raise InventoryRefusal("review unsupported listener TLS options")
        for ref in objects(
            coverage.read(tls, "certificateRefs", []), "certificateRefs"
        ):
            yield gateway_reference(ref, kind="Secret", keys=["tls.crt", "tls.key"])


def backend_tls(doc: Doc, coverage: Coverage) -> Iterable[Reference]:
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
    for ref in objects(
        coverage.read(validation, "caCertificateRefs", []), "caCertificateRefs"
    ):
        yield gateway_reference(ref, kind="ConfigMap", keys=["ca.crt"])


def route(doc: Doc, coverage: Coverage) -> Iterable[Reference]:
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


def passive(
    doc: Doc, coverage: Coverage, *, opaque: tuple[Path, ...] = ()
) -> Iterable[Reference]:
    coverage.opaque.update(opaque)
    return ()


def cilium(doc: Doc, coverage: Coverage) -> Iterable[Reference]:
    mapping(doc.get("spec", {}), "spec")
    objects(doc.get("specs", []), "specs")
    for section in ("spec", "specs"):
        coverage.opaque.update((section, *path) for path in CILIUM_LITERAL_MAPS)
        coverage.refusals.update(
            ((section, key), "review Cilium policy TLS references")
            for key in (
                "secret",
                "secrets",
                "terminatingTLS",
                "originatingTLS",
                "envoyConfig",
            )
        )
    return ()


workload = partial(pod, template=(("template", "template"), ("spec", "pod spec")))
data_object = partial(passive, opaque=(("data",), ("binaryData",), ("stringData",)))
HANDLERS: dict[tuple[str, str], Callable[[Doc, Coverage], Iterable[Reference]]] = {
    ("v1", "Pod"): pod,
    ("v1", "ServiceAccount"): service_account,
    **{("apps/v1", k): workload for k in ("Deployment", "DaemonSet")},
    ("apps/v1", "StatefulSet"): partial(
        workload,
        opaque=(
            ("spec", "volumeClaimTemplates", "metadata", "labels"),
            ("spec", "volumeClaimTemplates", "metadata", "annotations"),
            ("spec", "volumeClaimTemplates", "spec", "selector", "matchLabels"),
        ),
    ),
    ("batch/v1", "Job"): workload,
    ("networking.k8s.io/v1", "Ingress"): ingress,
    ("gateway.networking.k8s.io/v1", "Gateway"): gateway,
    **{
        ("gateway.networking.k8s.io/" + v, "BackendTLSPolicy"): backend_tls
        for v in ("v1", "v1alpha3")
    },
    ("gateway.networking.k8s.io/v1", "HTTPRoute"): route,
    ("cilium.io/v2", "CiliumNetworkPolicy"): cilium,
    **{("v1", k): data_object for k in ("ConfigMap", "Secret")},
    ("v1", "Service"): partial(passive, opaque=(("spec", "selector"),)),
    ("v1", "Namespace"): passive,
    ("networking.k8s.io/v1", "NetworkPolicy"): partial(
        passive, opaque=NETWORK_POLICY_LITERAL_MAPS
    ),
    **{
        ("rbac.authorization.k8s.io/v1", k): passive
        for k in ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding")
    },
    ("argoproj.io/v1alpha1", "AppProject"): passive,
    ("argoproj.io/v1alpha1", "Application"): partial(
        passive,
        opaque=(
            *(
                ("spec", source, tool, field)
                for source in ("source", "sources")
                for tool, field in (
                    ("helm", "valuesObject"),
                    ("kustomize", "commonLabels"),
                    ("kustomize", "commonAnnotations"),
                )
            ),
            ("spec", "syncPolicy", "managedNamespaceMetadata", "labels"),
            ("spec", "syncPolicy", "managedNamespaceMetadata", "annotations"),
        ),
    ),
}


def references(api: str, kind: str, doc: Doc) -> Iterable[Reference]:
    handler = HANDLERS.get((api, kind))
    if handler is None:
        raise InventoryRefusal(
            "register coverage for this API version and resource type"
        )
    coverage = Coverage()
    try:
        yield from handler(doc, coverage)
        coverage.check(doc)
    except RecursionError as exc:
        raise InventoryRefusal(
            "remove cyclic or overly nested manifest structures"
        ) from exc


def volume_references(spec: Doc, coverage: Coverage) -> Iterator[Reference]:
    for volume in objects(spec.get("volumes", []), "volumes"):
        kind, src = one_source(
            volume,
            coverage,
            MOUNTS.keys()
            | {
                "projected",
                "emptyDir",
                "persistentVolumeClaim",
                "downwardAPI",
            },
            "name",
        )
        if kind in MOUNTS:
            name = (
                coverage.read(src, "secretName")
                if kind == "secret"
                else src.get("name")
            )
            yield mount_reference(MOUNTS[kind], src, name)
        if kind == "projected":
            for projection in objects(src.get("sources"), "sources"):
                kind, ref = one_source(
                    projection,
                    coverage,
                    MOUNTS.keys() | {"serviceAccountToken", "downwardAPI"},
                )
                if kind in MOUNTS:
                    yield mount_reference(MOUNTS[kind], ref, ref.get("name"))
