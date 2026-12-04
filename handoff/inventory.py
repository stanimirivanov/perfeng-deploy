"""Derive the external delivery requirements from selected Kubernetes manifests."""
import re
from collections import defaultdict


def identifier(value, *, key=False):
    pattern = r"[-_.A-Za-z0-9]+" if key else r"[a-z0-9](?:[-.a-z0-9]*[a-z0-9])?"
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError("supply a literal resource name or key")
    return value


def reference(kind, name, keys=(), *, optional=False, whole=False, namespace=None):
    if type(optional) is not bool:
        raise ValueError("specify boolean optionality")
    return (namespace, kind, identifier(name), tuple(sorted(identifier(k, key=True) for k in keys)),
            whole, optional)


def one_source(source, allowed):
    if not isinstance(source, dict) or len(source) != 1 or next(iter(source)) not in allowed:
        raise ValueError("review and register this reference form")
    return next(iter(source.items()))


def mount_reference(kind, source, name_field):
    items = source.get("items")
    if items is not None and not isinstance(items, list):
        raise ValueError("supply a list of mounted keys")
    return reference(kind, source[name_field], [item["key"] for item in items or []],
                     optional=source.get("optional", False), whole=items is None)


def pod_references(spec):
    for image in spec.get("imagePullSecrets", []):
        yield reference("Secret", image["name"], whole=True)
    for container in [*spec.get("initContainers", []), *spec["containers"], *spec.get("ephemeralContainers", [])]:
        for env in container.get("env", []):
            if "valueFrom" in env:
                kind, ref = one_source(env["valueFrom"], {"secretKeyRef", "configMapKeyRef", "fieldRef", "resourceFieldRef"})
                if kind in {"secretKeyRef", "configMapKeyRef"}:
                    yield reference("Secret" if kind == "secretKeyRef" else "ConfigMap",
                                    ref["name"], [ref["key"]], optional=ref.get("optional", False))
        for env in container.get("envFrom", []):
            kind, ref = one_source({k: v for k, v in env.items() if k != "prefix"}, {"secretRef", "configMapRef"})
            yield reference("Secret" if kind == "secretRef" else "ConfigMap",
                            ref["name"], whole=True, optional=ref.get("optional", False))
    for volume in spec.get("volumes", []):
        kind, src = one_source({k: v for k, v in volume.items() if k != "name"},
                               {"secret", "configMap", "projected", "emptyDir", "persistentVolumeClaim", "downwardAPI"})
        if kind in {"secret", "configMap"}:
            yield mount_reference("Secret" if kind == "secret" else "ConfigMap",
                                  src, "secretName" if kind == "secret" else "name")
        if kind == "projected":
            for projection in src["sources"]:
                kind, ref = one_source(projection, {"secret", "configMap", "serviceAccountToken", "downwardAPI"})
                if kind in {"secret", "configMap"}:
                    yield mount_reference("Secret" if kind == "secret" else "ConfigMap", ref, "name")


def gateway_reference(ref, *, kind, keys):
    if ref.get("group", "") != "" or ref.get("kind", kind) != kind:
        raise ValueError("review the referenced resource kind and group")
    ns = identifier(ref["namespace"]) if "namespace" in ref else None
    return reference(kind, ref["name"], keys, namespace=ns)


def references(api, kind, doc):
    spec = doc.get("spec", {})
    if (api, kind) == ("v1", "Pod"):
        yield from pod_references(spec)
    elif (api == "apps/v1" and kind in {"Deployment", "StatefulSet", "DaemonSet"}) or (api, kind) == ("batch/v1", "Job"):
        yield from pod_references(spec["template"]["spec"])
    elif (api, kind) == ("v1", "ServiceAccount"):
        for ref in [*doc.get("imagePullSecrets", []), *doc.get("secrets", [])]:
            yield reference("Secret", ref["name"], whole=True)
    elif (api, kind) == ("networking.k8s.io/v1", "Ingress"):
        if any("resource" in backend for backend in [spec.get("defaultBackend", {}),
               *(path["backend"] for rule in spec.get("rules", []) for path in rule["http"]["paths"])]):
            raise ValueError("review the Ingress resource backend")
        for tls in spec.get("tls", []):
            if "secretName" in tls:
                yield reference("Secret", tls["secretName"], ["tls.crt", "tls.key"])
    elif (api, kind) == ("gateway.networking.k8s.io/v1", "Gateway"):
        if "infrastructure" in spec or "tls" in spec:
            raise ValueError("review the Gateway parameters")
        for listener in spec["listeners"]:
            tls = listener.get("tls", {})
            if set(tls) - {"mode", "certificateRefs"}:
                raise ValueError("review unsupported listener TLS options")
            for ref in tls.get("certificateRefs", []):
                yield gateway_reference(ref, kind="Secret", keys=["tls.crt", "tls.key"])
    elif api in {"gateway.networking.k8s.io/v1alpha3", "gateway.networking.k8s.io/v1"} and kind == "BackendTLSPolicy":
        validation = spec["validation"]
        if set(validation) - {"hostname", "caCertificateRefs", "wellKnownCACertificates", "subjectAltNames"} or "options" in spec:
            raise ValueError("review the backend trust configuration")
        for ref in validation.get("caCertificateRefs", []):
            yield gateway_reference(ref, kind="ConfigMap", keys=["ca.crt"])
    elif (api, kind) == ("gateway.networking.k8s.io/v1", "HTTPRoute"):
        for rule in spec["rules"]:
            if rule.get("filters"):
                raise ValueError("review the HTTPRoute filter")
            for backend in rule.get("backendRefs", []):
                if backend.get("kind", "Service") != "Service" or backend.get("group", "") or backend.get("filters"):
                    raise ValueError("review the HTTPRoute backend")
    elif (api == "v1" and kind in {"ConfigMap", "Secret", "Service", "Namespace"}
          or api == "networking.k8s.io/v1" and kind == "NetworkPolicy"
          or api == "rbac.authorization.k8s.io/v1" and kind in {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"}
          or api == "argoproj.io/v1alpha1" and kind in {"AppProject", "Application"}):
        return
    elif (api, kind) == ("cilium.io/v2", "CiliumNetworkPolicy"):
        def check_fields(node):
            if isinstance(node, dict):
                if set(node) & {"secret", "secrets", "terminatingTLS", "originatingTLS", "envoyConfig"}:
                    raise ValueError("review Cilium policy TLS references")
                for child in node.values():
                    check_fields(child)
            elif isinstance(node, list):
                for child in node:
                    check_fields(child)
        check_fields(spec)
        check_fields(doc.get("specs", []))
    else:
        raise ValueError("register coverage for this API version and resource type")


def sync_wave(meta):
    annotations = meta.get("annotations", {})
    if "argocd.argoproj.io/hook" in annotations:
        raise ValueError("review hook ordering")
    return int(annotations.get("argocd.argoproj.io/sync-wave", "0"))


def resource_name(meta):
    if "name" in meta:
        return identifier(meta["name"])
    prefix = meta["generateName"]
    identifier(prefix + "0")
    return prefix


def index_rows(rows, fields):
    index = {}
    for row in rows:
        try:
            identity = tuple(row[k] for k in fields)
            if identity in index:
                raise ValueError("remove duplicate classification or contract")
            index[identity] = row
        except (TypeError, KeyError) as exc:
            raise ValueError("supply a complete classification or contract identity") from exc
    return index


OBJECT_FIELDS = ("namespace", "kind", "name")
CONTRACT_FIELDS = ("application", "revision", *OBJECT_FIELDS)


def build_inventory(release, records, *, stages, classifications, contracts=()):
    ordering = {stage: i for i, stage in enumerate(stages)}
    if len(ordering) != len(stages) or not stages:
        raise ValueError("supply unique ordered release stages")
    decisions = index_rows(classifications, OBJECT_FIELDS)
    contracts = index_rows(contracts, CONTRACT_FIELDS)
    contracted_objects = {(app, *obj) for app, _, *obj in contracts}
    uses = defaultdict(list)
    producers = {}
    selected = {}
    for app, rev, stage, target_ns, doc in records:
        location = f"{app}@{rev} manifest"
        try:
            api, kind = doc["apiVersion"], identifier(doc["kind"], key=True)
            meta = doc["metadata"]
            name = resource_name(meta)
            location = f"{app}@{rev} {kind}/{name}"
            ns = identifier(meta.get("namespace", target_ns))
            wave = sync_wave(meta)
            if stage not in ordering:
                raise ValueError("assign a known release stage")
            if "name" in meta:
                selected_key = (app, rev, ns, kind, name)
                if selected_key in selected:
                    raise ValueError("resolve duplicate selected producer identity")
                selected[selected_key] = stage
            if api == "v1" and kind in {"Secret", "ConfigMap"}:
                identity = (ns, kind, name)
                if identity in producers or "name" not in meta:
                    raise ValueError("resolve ambiguous release producer")
                keys = set().union(*(doc.get(f, {}).keys() for f in ("data", "binaryData", "stringData")))
                producers[identity] = (app, stage, wave, keys)
            for ref_ns, ref_kind, obj, keys, whole, optional in references(api, kind, doc):
                identity = (ref_ns or ns, ref_kind, obj)
                if whole and (app, *identity) in contracted_objects:
                    contract = contracts.get((app, rev, *identity))
                    if contract is None:
                        raise ValueError("review the key contract for this component revision")
                    extra = contract["keys"]
                    if not isinstance(extra, list) or not extra:
                        raise ValueError("supply versioned component contract keys")
                    keys = tuple(sorted(set(keys) | {identifier(k, key=True) for k in extra}))
                consumer = dict(application=app, revision=rev, namespace=ns, kind=kind, name=name,
                                stage=stage, keys=list(keys), wholeObject=whole, optional=optional)
                uses[identity].append((wave, consumer))
        except (KeyError, TypeError, AttributeError, IndexError, ValueError) as exc:
            raise ValueError(f"{location}: review the manifest, reference form, key contract and delivery stage") from exc

    rows = []
    controller_gates = []
    for identity, entries in sorted(uses.items()):
        namespace, kind, name = identity
        external = []
        for wave, consumer in entries:
            if identity in producers:
                app, stage, producer_wave, keys = producers[identity]
                earlier = ordering[stage] < ordering[consumer["stage"]]
                same_sync = app == consumer["application"] and stage == consumer["stage"] and producer_wave <= wave
                if earlier or same_sync:
                    missing = sorted(set(consumer["keys"]) - keys)
                    if missing and not consumer["optional"]:
                        raise ValueError(f"{consumer['application']}@{consumer['revision']} {consumer['kind']}/{consumer['name']}: "
                                         f"supply {', '.join(missing)} in released {namespace}/{kind}/{name}")
                    continue
            if consumer not in external:
                external.append(consumer)
        if not external:
            continue
        external.sort(key=lambda c: (ordering[c["stage"]], c["application"], c["revision"], c["namespace"],
                                     c["kind"], c["name"], c["keys"], c["wholeObject"], c["optional"]))
        first = external[0]
        location = (f"{first['application']}@{first['revision']} {first['kind']}/{first['name']}"
                    f" uses {namespace}/{kind}/{name}")
        decision = decisions.get(identity, {})
        if not all(isinstance(decision.get(k), str) and decision[k].strip() for k in ("role", "procedure")):
            raise ValueError(f"{location}: assign delivery role and procedure")
        deadline = first["stage"]
        stage = decision.get("stage", deadline)
        if stage not in ordering or ordering[stage] > ordering[deadline]:
            raise ValueError(f"{location}: deliver by first use at {deadline}")
        row = dict(namespace=namespace, kind=kind, name=name, consumers=external,
                   keys=sorted({k for c in external for k in c["keys"]}),
                   wholeObject=any(c["wholeObject"] for c in external),
                   optional=all(c["optional"] for c in external),
                   deadline=deadline, stage=stage, role=decision["role"], procedure=decision["procedure"])
        if set(decision) & {"producer", "producerStage", "readiness"}:
            binding = decision.get("producer")
            readiness = decision.get("readiness")
            if not isinstance(readiness, str) or not readiness.strip():
                raise ValueError(f"{location}: supply an observable controller readiness condition")
            fields = ("application", "revision", "namespace", "kind", "name")
            if not isinstance(binding, dict) or set(binding) != set(fields):
                raise ValueError(f"{location}: identify the exact selected producer")
            identity_key = tuple(binding[f] for f in fields)
            if not all(isinstance(part, str) for part in identity_key) or identity_key not in selected:
                raise ValueError(f"{location}: bind the owner-declared output to a selected producer")
            producer_stage = selected[identity_key]
            if decision.get("producerStage", producer_stage) != producer_stage or ordering[producer_stage] >= ordering[deadline]:
                raise ValueError(f"{location}: select a producer at an earlier stage or classify for external delivery")
            row.update(producer=binding, producerStage=producer_stage, readiness=readiness)
            controller_gates.append(row)
            continue
        rows.append(row)
    return {"release": release, "requirements": sorted(rows, key=lambda r: ordering[r["stage"]]),
            "controllerReadiness": sorted(controller_gates, key=lambda r: ordering[r["stage"]])}


def compare_inventories(old, new):
    """Compare object-level delivery obligations, including readiness transitions."""
    def rows(inventory):
        return index_rows([*inventory["requirements"], *inventory.get("controllerReadiness", [])], OBJECT_FIELDS)

    before, after = rows(old), rows(new)
    return {
        "added": [after[k] for k in sorted(after.keys() - before.keys())],
        "changed": [{"before": before[k], "after": after[k]} for k in sorted(before.keys() & after.keys())
                    if before[k] != after[k]],
        "removed": [before[k] for k in sorted(before.keys() - after.keys())],
    }
