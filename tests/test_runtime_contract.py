"""Bind runtime Job templates to the selected ConfigMap and execution namespace."""

from copy import deepcopy
import json
import pytest
from handoff import Refused
from handoff.errors import Code
from handoff.inventory import runtime_jobs
from handoff.models import Record

POLICY = dict(
    deployment="control", namespaceEnv="EXEC_NS", volume="templates", pathPrefix="jobs/"
)
TEMPLATE = {
    "apiVersion": "batch/v1",
    "kind": "Job",
    "metadata": {"labels": {"type": "checkout"}},
}
CM = {
    "kind": "ConfigMap",
    "metadata": {"name": "registry", "namespace": "control"},
    "data": {"run": json.dumps(TEMPLATE), "ignored": "not a Job"},
}
POD = {
    "containers": [
        {"name": "sidecar", "env": [{"name": "OTHER", "value": "wrong"}]},
        {"name": "controller", "env": [{"name": "EXEC_NS", "value": "execution"}]},
    ],
    "volumes": [
        {"name": "scratch", "emptyDir": {}},
        {
            "name": "templates",
            "configMap": {
                "name": "registry",
                "items": [
                    {"key": "ignored", "path": "docs/ignore"},
                    {"key": "run", "path": "jobs/checkout.yaml"},
                ],
            },
        },
    ],
}
DEPLOY = {
    "kind": "Deployment",
    "metadata": {"name": "control", "namespace": "control"},
    "spec": {"template": {"spec": POD}},
}


def jobs(cm, deploy, policy=POLICY):
    records = [
        Record(
            "other",
            "old",
            "root",
            "elsewhere",
            {"kind": "ConfigMap", "metadata": {"name": "registry"}},
        ),
        Record(
            "all",
            "skip",
            "root",
            "control",
            {"kind": "Deployment", "metadata": {"name": "another"}},
        ),
        Record("templates", "cm-rev", "foundation", "default", cm),
        Record("control-plane", "deploy-rev", "workload", "default", deploy),
    ]
    return list(runtime_jobs(records, policy, json.loads))


def test_runtime_job_has_selected_source_and_destination():
    assert jobs(CM, DEPLOY) == [
        Record(
            "control-plane",
            "cm-rev",
            "run",
            "execution",
            {
                **TEMPLATE,
                "metadata": {
                    "labels": {"type": "checkout"},
                    "generateName": "registry-checkout-",
                },
            },
        )
    ]


def replace_field(document, path, value):
    for part in path[:-1]:
        document = document[part]
    document[path[-1]] = value


@pytest.mark.parametrize("field", POLICY)
def test_missing_runtime_policy_field_is_actionable(field):
    with pytest.raises(Refused) as refused:
        jobs(CM, DEPLOY, {k: v for k, v in POLICY.items() if k != field})
    assert str(refused.value) == f"expected a value for {field}"


POD_PATH = ["spec", "template", "spec"]
MOUNT = [*POD_PATH, "volumes", 1, "configMap"]
ENV_ERROR = "control-plane: review runtime registry contract and execution namespace"


@pytest.mark.parametrize(
    "target,path,value,reason",
    [
        ("cm", ["metadata"], [], "expected object for metadata"),
        ("cm", ["metadata", "name"], "", "expected a value for name"),
        (
            "cm",
            ["metadata", "namespace"],
            "another",
            "missing selected runtime ConfigMap",
        ),
        ("cm", ["data"], [], "expected object for runtime template data"),
        ("cm", ["data", "run"], False, "expected a value for job template"),
        ("cm", ["data", "run"], "[]", "expected object for Job"),
        (
            "cm",
            ["data", "run"],
            '{"apiVersion":"batch/v1","kind":"Pod"}',
            "control-plane revision cm-rev: review unsupported runtime template",
        ),
        (
            "cm",
            ["data", "run"],
            '{"apiVersion":"v1","kind":"Job"}',
            "control-plane revision cm-rev: review unsupported runtime template",
        ),
        (
            "cm",
            ["data", "run"],
            '{"apiVersion":"batch/v1","kind":"Job"}',
            "expected object for job metadata",
        ),
        ("deploy", ["spec"], [], "expected object for spec"),
        ("deploy", ["spec", "template"], [], "expected object for template"),
        ("deploy", POD_PATH, [], "expected object for pod spec"),
        ("deploy", [*POD_PATH, "containers"], {}, "expected objects for containers"),
        ("deploy", [*POD_PATH, "containers", 1, "env"], {}, "expected objects for env"),
        (
            "deploy",
            [*POD_PATH, "containers", 0, "env", 0, "name"],
            "EXEC_NS",
            ENV_ERROR,
        ),
        (
            "deploy",
            [*POD_PATH, "containers", 1, "env", 0, "name"],
            "MISSING",
            ENV_ERROR,
        ),
        ("deploy", [*POD_PATH, "containers", 1, "env", 0, "value"], "", ENV_ERROR),
        (
            "deploy",
            [*POD_PATH, "containers", 1, "env", 0, "value"],
            1,
            "expected a value for execution namespace",
        ),
        ("deploy", [*POD_PATH, "volumes"], {}, "expected objects for volumes"),
        ("deploy", [*POD_PATH, "volumes", 0, "name"], "templates", ENV_ERROR),
        ("deploy", [*POD_PATH, "volumes", 1, "name"], "wrong", ENV_ERROR),
        ("deploy", MOUNT, [], "expected object for runtime ConfigMap"),
        ("deploy", [*MOUNT, "name"], "", "expected a value for name"),
        ("deploy", [*MOUNT, "items"], False, "expected objects for items"),
        ("deploy", [*MOUNT, "items", 1, "path"], "", "expected a value for item path"),
        (
            "deploy",
            [*MOUNT, "items", 1, "key"],
            [],
            "expected a value for template key",
        ),
    ],
)
def test_runtime_template_refusal_identifies_broken_contract(
    target, path, value, reason
):
    cm, deploy = deepcopy(CM), deepcopy(DEPLOY)
    replace_field(cm if target == "cm" else deploy, path, value)
    with pytest.raises(Refused) as refused:
        jobs(cm, deploy)
    assert refused.value.code in {Code.INPUT, Code.INVENTORY}
    assert str(refused.value) == reason
