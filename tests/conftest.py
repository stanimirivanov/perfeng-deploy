"""Shared fixtures for current-format retained releases."""

import json

import pytest
from handoff.models import Record
from test_runtime_contract import CM, DEPLOY, POLICY, TEMPLATE


@pytest.fixture
def runtime_selection():
    return {
        "stages": ["root", "run"],
        "target": {},
        "runtimeTemplates": POLICY,
    }


@pytest.fixture
def runtime_records():
    job = {
        **TEMPLATE,
        "spec": {"template": {"spec": {"containers": [{"name": "worker"}]}}},
    }
    registry = {**CM, "data": {**CM["data"], "run": json.dumps(job)}}
    return [
        Record("runtime", "a" * 40, "root", "control", manifest)
        for manifest in (
            {**registry, "apiVersion": "v1"},
            {**DEPLOY, "apiVersion": "apps/v1"},
        )
    ]
