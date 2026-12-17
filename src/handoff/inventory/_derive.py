"""Resolve releases, consumers, and controller ordering into delivery obligations."""

from collections import defaultdict
from collections.abc import Iterable
from typing import NamedTuple
from handoff._validation import InventoryRefusal, mapping, required_text, strings
from handoff.errors import Refused
from handoff._validation import objects
from handoff.models import Inventory, Record, Reference, Requirement
from ._references import Doc, data_key, references, resource_name

Identity = tuple[str, str, str]
Index = dict[tuple[str, ...], Doc]
Uses = dict[Identity, list[tuple[int, Doc]]]


class Producer(NamedTuple):
    application: str
    stage: str
    wave: int
    keys: set[str]

    def available_to(self, consumer: Doc, wave: int, ordering: dict[str, int]) -> bool:
        if ordering[self.stage] < ordering[consumer["stage"]]:
            return True
        return (
            self.application == consumer["application"]
            and self.stage == consumer["stage"]
            and self.wave <= wave
        )


class Collected(NamedTuple):
    uses: Uses
    producers: dict[Identity, Producer]
    selected: dict[tuple[str, ...], str]


def non_hook_wave(meta: Doc) -> int:
    annotations = mapping(meta.get("annotations", {}), "annotations")
    if "argocd.argoproj.io/hook" in annotations:
        raise InventoryRefusal("review hook ordering")
    value = annotations.get("argocd.argoproj.io/sync-wave", "0")
    if not isinstance(value, (str, int)):
        raise InventoryRefusal("specify an integer sync wave")
    try:
        return int(value)
    except ValueError as exc:
        raise InventoryRefusal("specify an integer sync wave") from exc


def manifest_name(meta: Doc) -> str:
    if "name" in meta:
        return resource_name(meta["name"])
    prefix = required_text(meta.get("generateName"), "generateName")
    # Appending a legal suffix character validates the generateName prefix.
    resource_name(prefix + "0")
    return str(prefix)


def index_rows(rows: Iterable[Doc], fields: tuple[str, ...]) -> Index:
    index = {}
    for row in rows:
        if not isinstance(row, dict) or not all(
            isinstance(row.get(k), str) for k in fields
        ):
            raise InventoryRefusal(
                "supply a complete classification or contract identity"
            )
        identity = tuple(row[k] for k in fields)
        if identity in index:
            raise InventoryRefusal("remove duplicate classification or contract")
        index[identity] = row
    return index


OBJECT_FIELDS = ("namespace", "kind", "name")
CONTRACT_FIELDS = ("application", "revision", *OBJECT_FIELDS)


def required_keys(
    ref: Reference,
    consumer: tuple[str, str],
    identity: Identity,
    contracts: Index,
    contracted_objects: set[tuple[str, ...]],
) -> tuple[str, ...]:
    app, rev = consumer
    keys = ref.keys
    if ref.whole and (app, *identity) in contracted_objects:
        contract = contracts.get((app, rev, *identity))
        if contract is None:
            raise InventoryRefusal(
                "review the key contract for this component revision"
            )
        extra = contract.get("keys")
        if not isinstance(extra, list) or not extra:
            raise InventoryRefusal("supply versioned component contract keys")
        keys = tuple(sorted(set(keys) | {data_key(k) for k in extra}))
    return keys


def collect(
    records: Iterable[Record], ordering: dict[str, int], contracts: Index
) -> Collected:
    contracted_objects = {(app, *obj) for app, _, *obj in contracts}
    uses: Uses = defaultdict(list)
    producers: dict[Identity, Producer] = {}
    selected: dict[tuple[str, ...], str] = {}
    for app, rev, stage, target_ns, doc in records:
        location = f"{app}@{rev} manifest"
        try:
            doc = mapping(doc, "manifest")
            api = required_text(doc.get("apiVersion"), "apiVersion")
            kind = data_key(doc.get("kind"))
            meta = mapping(doc.get("metadata"), "metadata")
            name = manifest_name(meta)
            location = f"{app}@{rev} {kind}/{name}"
            ns = resource_name(meta.get("namespace", target_ns))
            wave = non_hook_wave(meta)
            if stage not in ordering:
                raise InventoryRefusal("assign a known release stage")
            if "name" in meta:
                selected_key = (app, rev, ns, kind, name)
                if selected_key in selected:
                    raise InventoryRefusal(
                        "resolve duplicate selected producer identity"
                    )
                selected[selected_key] = stage
            register_producer(
                (ns, kind, name),
                Record(app, rev, stage, target_ns, doc),
                wave,
                producers,
            )
            for ref in references(api, kind, doc):
                whole, optional = ref.whole, ref.optional
                identity = (ref.namespace or ns, ref.kind, ref.name)
                keys = required_keys(
                    ref, (app, rev), identity, contracts, contracted_objects
                )
                consumer = dict(
                    application=app,
                    revision=rev,
                    namespace=ns,
                    kind=kind,
                    name=name,
                    stage=stage,
                    keys=list(keys),
                    wholeObject=whole,
                    optional=optional,
                )
                uses[identity].append((wave, consumer))
        except Refused as exc:
            raise InventoryRefusal(str(exc), location=location) from exc

    return Collected(uses, producers, selected)


def resolve(
    identity: Identity,
    entries: list[tuple[int, Doc]],
    producers: dict[Identity, Producer],
    ordering: dict[str, int],
) -> list[Doc]:
    namespace, kind, name = identity
    external = []
    for wave, consumer in entries:
        if identity in producers:
            producer = producers[identity]
            if producer.available_to(consumer, wave, ordering):
                missing = sorted(set(consumer["keys"]) - producer.keys)
                if missing and not consumer["optional"]:
                    raise InventoryRefusal(
                        f"{consumer['application']}@{consumer['revision']} {consumer['kind']}/{consumer['name']}: "
                        f"supply {', '.join(missing)} in released {namespace}/{kind}/{name}"
                    )
                continue
        if consumer not in external:
            external.append(consumer)
    if not external:
        return []
    external.sort(
        key=lambda c: (
            ordering[c["stage"]],
            c["application"],
            c["revision"],
            c["namespace"],
            c["kind"],
            c["name"],
            c["keys"],
            c["wholeObject"],
            c["optional"],
        )
    )
    return external


def classify(
    identity: Identity, external: list[Doc], decisions: Index, ordering: dict[str, int]
) -> Requirement:
    namespace, kind, name = identity
    first = external[0]
    location = (
        f"{first['application']}@{first['revision']} {first['kind']}/{first['name']}"
        f" uses {namespace}/{kind}/{name}"
    )
    decision = decisions.get(identity, {})
    if not all(
        isinstance(decision.get(k), str) and decision[k].strip()
        for k in ("role", "procedure")
    ):
        raise InventoryRefusal(f"{location}: assign delivery role and procedure")
    deadline = first["stage"]
    stage = decision.get("stage", deadline)
    if (
        not isinstance(stage, str)
        or stage not in ordering
        or ordering[stage] > ordering[deadline]
    ):
        raise InventoryRefusal(f"{location}: deliver by first use at {deadline}")
    row = Requirement(
        namespace=namespace,
        kind=kind,
        name=name,
        consumers=external,
        keys=sorted({k for c in external for k in c["keys"]}),
        wholeObject=any(c["wholeObject"] for c in external),
        optional=all(c["optional"] for c in external),
        deadline=deadline,
        stage=stage,
        role=decision["role"],
        procedure=decision["procedure"],
    )
    # Preserve the exact bytes of releases that predate source classification.
    if "source" in decision:
        if (
            decision["source"] not in ("external", "generated")
            or "producer" in decision
        ):
            raise InventoryRefusal(f"{location}: supply one supported input source")
        row["source"] = decision["source"]
    return row


def bind_controller(
    row: Requirement,
    decision: Doc,
    selected: dict[tuple[str, ...], str],
    ordering: dict[str, int],
) -> None:
    deadline = row["deadline"]
    location = f"{row['namespace']}/{row['kind']}/{row['name']}"
    binding = decision.get("producer")
    readiness = decision.get("readiness")
    if not isinstance(readiness, str) or not readiness.strip():
        raise InventoryRefusal(
            f"{location}: supply an observable controller readiness condition"
        )
    fields = ("application", "revision", "namespace", "kind", "name")
    if not isinstance(binding, dict) or set(binding) != set(fields):
        raise InventoryRefusal(f"{location}: identify the exact selected producer")
    identity_key = tuple(binding[f] for f in fields)
    if (
        not all(isinstance(part, str) for part in identity_key)
        or identity_key not in selected
    ):
        raise InventoryRefusal(
            f"{location}: bind the owner-declared output to a selected producer"
        )
    producer_stage = selected[identity_key]
    if (
        decision.get("producerStage", producer_stage) != producer_stage
        or ordering[producer_stage] >= ordering[deadline]
    ):
        raise InventoryRefusal(
            f"{location}: select a producer at an earlier stage or classify for external delivery"
        )
    row["producer"] = binding
    row["producerStage"] = producer_stage
    row["readiness"] = readiness


def build_inventory(
    release: Doc,
    records: Iterable[Record],
    *,
    stages: list[str],
    classifications: list[Doc],
    contracts: Iterable[Doc] = (),
) -> Inventory:
    """Derive external obligations by producer order, key contract and first use.

    Args:
        release: Provenance to retain alongside the derived requirements.
        records: Selected manifests with Application and destination identities.
        stages: Ordered delivery stages.
        classifications: Ownership decisions for external objects.
        contracts: Revision-bound key requirements for whole-object references.
    Returns:
        Ordered external requirements and selected controller readiness gates.
    Raises:
        Refused: A selected reference has no supported meaning or timely delivery.
    """
    ordering = {stage: i for i, stage in enumerate(strings(stages, "stages"))}
    if len(ordering) != len(stages) or not stages:
        raise InventoryRefusal("supply unique ordered release stages")
    decisions = index_rows(classifications, OBJECT_FIELDS)
    collected = collect(records, ordering, index_rows(contracts, CONTRACT_FIELDS))
    rows, gates = [], []
    for identity, entries in sorted(collected.uses.items()):
        external = resolve(identity, entries, collected.producers, ordering)
        if external:
            row = classify(identity, external, decisions, ordering)
            decision = decisions[identity]
            if set(decision) & {"producer", "producerStage", "readiness"}:
                bind_controller(row, decision, collected.selected, ordering)
                gates.append(row)
            else:
                rows.append(row)
    return {
        "release": release,
        "requirements": sorted(rows, key=lambda row: ordering[row["stage"]]),
        "controllerReadiness": sorted(gates, key=lambda row: ordering[row["stage"]]),
    }


def compare_inventories(old: Doc, new: Doc) -> Doc:
    """Compare object-level delivery obligations, including readiness transitions."""

    def rows(inventory: Doc) -> Index:
        return index_rows(
            [
                *objects(inventory.get("requirements"), "requirements"),
                *objects(
                    inventory.get("controllerReadiness", []), "controllerReadiness"
                ),
            ],
            OBJECT_FIELDS,
        )

    before, after = rows(old), rows(new)
    return {
        "added": [after[k] for k in sorted(after.keys() - before.keys())],
        "changed": [
            {"before": before[k], "after": after[k]}
            for k in sorted(before.keys() & after.keys())
            if before[k] != after[k]
        ],
        "removed": [before[k] for k in sorted(before.keys() - after.keys())],
    }


def register_producer(
    identity: Identity, record: Record, wave: int, producers: dict[Identity, Producer]
) -> None:
    app, _, stage, _, doc = record
    ns, kind, name = identity
    meta, api = doc["metadata"], doc["apiVersion"]
    if api == "v1" and kind in {"Secret", "ConfigMap"}:
        identity = (ns, kind, name)
        if identity in producers or "name" not in meta:
            raise InventoryRefusal("resolve ambiguous release producer")
        produced_keys: set[str] = set().union(
            *(
                mapping(doc.get(f, {}), f).keys()
                for f in ("data", "binaryData", "stringData")
            )
        )
        producers[identity] = Producer(app, stage, wave, produced_keys)
