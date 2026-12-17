"""Retained migration admission checks."""

import json
from copy import deepcopy

import pytest
from activation.stage import (
    Destination,
    kubeconfig,
    recording_processes,
)

from handoff.cli import main

from .client import run_candidate_cli
from .release import migration_release, mismatched_migration, without_migration


@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_invalid_stage_prevents_migration_preview(
    checkout, monkeypatch, tmp_path, capsys
):
    destination = Destination()
    recording_processes(monkeypatch, destination)
    target = kubeconfig(
        tmp_path,
        {
            "server": "https://unused.invalid",
            "certificate-authority-data": "test-ca",
        },
    )
    command = [
        "migration",
        *checkout,
        "--registration",
        target,
        "--evidence",
        str(tmp_path),
        "--attempt",
        "first",
        "--writer-uid",
        "writer-uid",
        "--ledger-digest",
        "sha256:" + "a" * 64,
    ]
    assert main(command) == 1
    result = capsys.readouterr()
    assert "preparation stage inputs blocked" in result.err
    assert not result.out
    assert {method for method, *_ in destination.calls} == {"GET"}


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_invalid_release_target_authority_and_stage_cannot_create(wire, tmp_path):
    api, cwd, args, _, grant, writer, _ = wire
    command = [*args, "--authorization", str(grant), "--submit", str(writer)]
    invalid_release = command.copy()
    invalid_release[2] = "sha256:" + "f" * 64
    assert run_candidate_cli(cwd, invalid_release).returncode == 1

    changed = json.loads(grant.read_bytes())
    changed["items"][0]["metadata"]["annotations"]["perfeng.io/request-digest"] = (
        "sha256:" + "f" * 64
    )
    different_grant = tmp_path / "different-grant"
    different_grant.write_text(json.dumps(changed))
    invalid_authority = command.copy()
    invalid_authority[invalid_authority.index("--authorization") + 1] = str(
        different_grant
    )
    assert "authorization differs" in run_candidate_cli(cwd, invalid_authority).stderr

    api.stage.cluster_uid = "foreign-cluster"
    assert "cluster differs" in run_candidate_cli(cwd, command).stderr
    api.stage.cluster_uid = "registered"
    api.stage.versions["perfeng-control-plane-database"] = "10"
    assert "preparation stage inputs blocked" in run_candidate_cli(cwd, command).stderr
    assert not api.fence_requests and not api.fence_updates
    assert not api.requests and not api.accepted and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_missing_replaced_or_changed_fence_refuses_before_writing(wire):
    api, cwd, args, _, grant, writer, _ = wire
    command = [*args, "--authorization", str(grant), "--submit", str(writer)]
    original = deepcopy(api.fence)
    api.fence = None
    assert "fence unavailable" in run_candidate_cli(cwd, command).stderr
    for fields in (
        {"uid": "replacement", "resourceVersion": "60"},
        {"resourceVersion": "61"},
    ):
        api.fence = deepcopy(original)
        api.fence["metadata"].update(fields)
        assert "fence unavailable" in run_candidate_cli(cwd, command).stderr
    api.fence = original
    api.fence["data"] = {"request-digest": "wrong"}
    assert "fence unavailable" in run_candidate_cli(cwd, command).stderr
    assert not api.fence_requests and not api.fence_updates
    assert not api.requests and not api.accepted and api.effects() == 0


@pytest.mark.parametrize(
    "checkout, diagnostic",
    [
        (without_migration, "exactly one retained migration"),
        (mismatched_migration, "differs from the selected Control Plane"),
    ],
    indirect=["checkout"],
)
def test_invalid_retained_migration_stops_before_api(
    checkout, monkeypatch, tmp_path, capsys, diagnostic
):
    destination = Destination()
    recording_processes(monkeypatch, destination)
    target = kubeconfig(
        tmp_path,
        {
            "server": "https://unused.invalid",
            "certificate-authority-data": "test-ca",
        },
    )
    command = [
        "migration",
        *checkout,
        "--registration",
        target,
        "--evidence",
        str(tmp_path),
        "--attempt",
        "first",
        "--writer-uid",
        "writer-uid",
        "--ledger-digest",
        "sha256:" + "a" * 64,
    ]
    assert main(command) == 1
    assert diagnostic in capsys.readouterr().err
    assert not destination.calls
