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
