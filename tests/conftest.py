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


@pytest.fixture
def archived_package_enrollment(monkeypatch):
    """Replay the enrolled names covered by the original Cosign evidence."""
    from importlib import resources
    from pathlib import Path
    import acquisition_graph

    archived = Path(__file__).parent / "fixtures/operations-provenance"
    policy = json.loads((archived / "packages.json").read_bytes())
    original = resources.files
    monkeypatch.setattr(
        resources,
        "files",
        lambda module: archived if module == "handoff.registry" else original(module),
    )
    monkeypatch.setattr(acquisition_graph, "RELEASES", policy["releases"])
    monkeypatch.setattr(acquisition_graph, "ARGO", policy["argo"])
