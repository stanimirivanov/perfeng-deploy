"""Check release and controller ordering for externally delivered objects."""

import pytest
from handoff import Refused
from handoff.inventory import build_inventory
from handoff.models import Record

NAME = "store.prod-1"


@pytest.fixture
def delivery_case():
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "reader"},
        "spec": {"containers": [], "imagePullSecrets": [{"name": NAME}]},
    }
    read = Record("control", "revision", "work", "ns", pod)
    controller = Record(
        "control",
        "revision",
        "base",
        "ns",
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "issuer"}},
    )
    identity = dict(namespace="ns", kind="Secret", name=NAME)
    owner = dict(
        application="control",
        revision="revision",
        namespace="ns",
        kind="Service",
        name="issuer",
    )
    return (
        [controller, read],
        {**identity, "role": "Storage", "procedure": "supply"},
        owner,
    )


def derive(records, rows, *, contracts=()):
    return build_inventory(
        {"release": "one"},
        records,
        stages=["base", "work"],
        classifications=rows,
        contracts=contracts,
    )


def test_controller_gate_includes_exact_identity_readiness_and_earliest_delivery(
    delivery_case,
):
    from handoff.inventory import compare_inventories

    records, row, owner = delivery_case
    external = derive(records, [row])
    gate = derive(records, [{**row, "producer": owner, "readiness": "KeysReady"}])
    (before,) = external["requirements"]
    after = {
        **before,
        "producer": owner,
        "producerStage": "base",
        "readiness": "KeysReady",
    }
    assert gate == {
        "release": {"release": "one"},
        "requirements": [],
        "controllerReadiness": [after],
    }
    assert compare_inventories(external, gate) == {
        "added": [],
        "removed": [],
        "changed": [{"before": before, "after": after}],
    }
    assert compare_inventories({"requirements": []}, gate) == {
        "added": [after],
        "changed": [],
        "removed": [],
    }


@pytest.mark.parametrize(
    "changes,reason",
    [
        ({"readiness": " "}, "supply an observable controller readiness condition"),
        ({"producer": None}, "identify the exact selected producer"),
        ({"producer": {}}, "identify the exact selected producer"),
        (
            {"producerStage": "work"},
            "select a producer at an earlier stage or classify for external delivery",
        ),
    ],
)
def test_unusable_controller_evidence_locates_the_gate(delivery_case, changes, reason):
    records, row, owner = delivery_case
    with pytest.raises(Refused) as refused:
        derive(records, [{**row, "readiness": "Ready", "producer": owner, **changes}])
    assert str(refused.value) == f"ns/Secret/{NAME}: {reason}"


@pytest.mark.parametrize(
    "field", ["application", "revision", "namespace", "kind", "name"]
)
def test_controller_output_binds_every_identity_field(delivery_case, field):
    records, row, owner = delivery_case
    owner[field] = "different"
    with pytest.raises(Refused) as refused:
        derive(records, [{**row, "readiness": "Ready", "producer": owner}])
    assert (
        str(refused.value)
        == f"ns/Secret/{NAME}: bind the owner-declared output to a selected producer"
    )


@pytest.mark.parametrize(
    "changes,reason",
    [
        ({"role": " "}, "assign delivery role and procedure"),
        ({"procedure": 1}, "assign delivery role and procedure"),
        ({"stage": False}, "deliver by first use at work"),
        ({"stage": "unselected"}, "deliver by first use at work"),
    ],
)
def test_delivery_refusal_names_consumer_and_first_use(delivery_case, changes, reason):
    records, row, _ = delivery_case
    with pytest.raises(Refused) as refused:
        derive(records, [{**row, **changes}])
    assert (
        str(refused.value)
        == f"control@revision Pod/reader uses ns/Secret/{NAME}: {reason}"
    )


@pytest.mark.parametrize(
    "app,stage,wave,external",
    [
        ("control", "work", -1, False),
        ("control", "work", 0, False),
        ("control", "work", 1, True),
        ("other", "work", -1, True),
        ("other", "base", 7, False),
    ],
)
def test_only_ordered_producers_satisfy_first_use(
    delivery_case, app, stage, wave, external
):
    _, read = delivery_case[0]
    row = delivery_case[1]
    obj = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": NAME,
            "annotations": {"argocd.argoproj.io/sync-wave": str(wave)},
        },
    }
    maker = Record(app, "r2", stage, "ns", obj)
    assert bool(derive([maker, read], [row])["requirements"]) == external


@pytest.mark.parametrize(
    "annotation,reason",
    [
        ({"argocd.argoproj.io/hook": "Sync"}, "review hook ordering"),
        ({"argocd.argoproj.io/sync-wave": "bad"}, "specify an integer sync wave"),
        ({"argocd.argoproj.io/sync-wave": []}, "specify an integer sync wave"),
    ],
)
def test_wave_refusal_names_the_consumer(delivery_case, annotation, reason):
    _, read = delivery_case[0]
    read.manifest["metadata"]["annotations"] = annotation
    with pytest.raises(Refused) as refused:
        derive([read], [delivery_case[1]])
    assert str(refused.value) == "control@revision Pod/reader: " + reason


@pytest.mark.parametrize("key_field", ["data", "binaryData", "stringData"])
def test_release_producer_supplies_only_present_keys(delivery_case, key_field):
    _, read = delivery_case[0]
    spec = read.manifest["spec"]
    spec.pop("imagePullSecrets")
    ref = {"name": NAME, "key": "config"}
    spec["containers"] = [{"env": [{"valueFrom": {"secretKeyRef": ref}}]}]
    obj = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": NAME},
        key_field: {"config": ""},
    }
    producer = Record("control", "r2", "base", "ns", obj)
    assert derive([producer, read], [])["requirements"] == []
    obj[key_field].clear()
    with pytest.raises(Refused) as refused:
        derive([producer, read], [])
    assert (
        str(refused.value)
        == f"control@revision Pod/reader: supply config in released ns/Secret/{NAME}"
    )
    ref["optional"] = True
    assert derive([producer, read], [])["requirements"] == []


def test_late_release_producer_does_not_hide_earlier_external_use(delivery_case):
    (_, late), row, _ = delivery_case
    early = late._replace(application="bootstrap", stage="base")
    secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": NAME}}
    producer = late._replace(manifest=secret)
    (required,) = derive([producer, late, early], [row])["requirements"]
    assert (required["namespace"], required["kind"], required["name"]) == (
        "ns",
        "Secret",
        NAME,
    )
    assert required["deadline"] == required["stage"] == "base"
    assert required["consumers"] == [
        dict(
            application="bootstrap",
            revision="revision",
            namespace="ns",
            kind="Pod",
            name="reader",
            stage="base",
            keys=[],
            wholeObject=True,
            optional=False,
        )
    ]


def test_two_applications_cannot_supply_the_same_secret(delivery_case):
    (_, read), _, _ = delivery_case
    secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": NAME}}
    first = read._replace(manifest=secret)
    with pytest.raises(Refused, match="ambiguous release producer") as refused:
        derive([first, first._replace(application="other")], [])
    assert refused.value.location == f"other@revision Secret/{NAME}"


@pytest.mark.parametrize("keys", [[], "key"])
def test_whole_object_requires_a_nonempty_list_of_contract_keys(delivery_case, keys):
    records, row, _ = delivery_case
    contract = dict(
        application="control",
        revision="revision",
        namespace="ns",
        kind="Secret",
        name=NAME,
        keys=keys,
    )
    with pytest.raises(Refused, match="supply versioned component contract keys"):
        derive(records, [row], contracts=[contract])


@pytest.mark.parametrize(
    "partial", [{"producer": {}}, {"readiness": "Ready"}, {"producerStage": "base"}]
)
def test_partial_controller_binding_cannot_become_external_delivery(
    delivery_case, partial
):
    records, row, _ = delivery_case
    with pytest.raises(Refused) as refused:
        derive(records, [{**row, **partial}])
    assert f"ns/Secret/{NAME}" in str(refused.value)


def test_controller_gates_follow_stage_order_before_object_name(delivery_case):
    (issuer, late), row, owner = delivery_case
    early_doc = {
        **late.manifest,
        "metadata": {"name": "earlier"},
        "spec": {"containers": [], "imagePullSecrets": [{"name": "z-first"}]},
    }
    early = late._replace(stage="middle", manifest=early_doc)
    rows = [
        {**row, "name": name, "producer": owner, "readiness": "Ready"}
        for name in [NAME, "z-first"]
    ]
    result = build_inventory(
        {},
        [issuer, late, early],
        stages=["base", "middle", "work"],
        classifications=rows,
    )
    assert [(r["name"], r["stage"]) for r in result["controllerReadiness"]] == [
        ("z-first", "middle"),
        (NAME, "work"),
    ]
