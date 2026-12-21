"""Exercise the protected root sync through the shipped CLI and verified stages."""

from copy import deepcopy
import json
import subprocess
from cryptography.hazmat.primitives.asymmetric import ec

import pytest

from checkout_fixtures import project_for
from handoff.cli import main
from .target import (
    refused,
)
from .stage import (
    CA,
    Destination,
    enroll_keys,
    install_claim,
    kubeconfig,
    recording_processes,
    verdict,
)

from .stage import checkout as checkout_fixture


from .argo import SyncDestination, release_with_due_root_input

checkout = checkout_fixture


def held_root(target, args, tmp_path, capsys):
    assert main(["preview-root", *args]) == 0
    desired = json.loads(capsys.readouterr().out)["root"]["desired"]
    project = project_for(desired)
    project["metadata"]["uid"] = "project-uid"
    target.save_project(project)
    preview = ["preview-root", *args, "--hold-project-uid", "project-uid"]
    assert main(preview) == 0
    target.install_hold(json.loads(capsys.readouterr().out)["admission"]["items"])
    assert main([*preview, "--create-writer-uid", "writer-uid"]) == 0
    old = json.loads(capsys.readouterr().out)["replaceApplicationPolicy"]
    target.install([old])
    prior = tmp_path / "create.json"
    prior.write_text(json.dumps(old))
    assert (
        main(
            [
                "create-root",
                *args,
                "--authorization",
                str(prior),
                "--writer-kubeconfig",
                str(tmp_path / "writer"),
            ]
        )
        == 0
    )
    capsys.readouterr()
    return prior


@pytest.fixture
def reviewed_sync(checkout, monkeypatch, tmp_path, capsys):
    recording_processes(monkeypatch, Destination())
    registration = kubeconfig(
        tmp_path,
        {"server": "https://unused.invalid", "certificate-authority-data": "test-ca"},
    )
    config = json.loads((tmp_path / "kubeconfig").read_bytes())
    for name, token in (("writer", "creator-token"), ("sync-writer", "sync-token")):
        config["users"][0]["user"]["token"] = token
        (tmp_path / name).write_text(json.dumps(config))
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    target = SyncDestination(tmp_path, subprocess.run)
    monkeypatch.setattr(subprocess, "run", target.run)
    args = [*checkout, "--registration", registration]
    prior = held_root(target, args, tmp_path, capsys)
    return approve_sync(target, args, prior, evidence, capsys)


def approve_sync(target, args, prior, evidence, capsys):
    directory = evidence.parent
    stage = ["verify-stage", *args, "--evidence", str(evidence)]
    row = verdict(stage, capsys, "root", status=1)[CA]
    key = ec.generate_private_key(ec.SECP256R1())
    enroll_keys(directory, [(row, key)])
    install_claim(directory, row, key)
    assert verdict(stage, capsys, "root")[CA]["status"] == "verified"
    sync = [*args, "--evidence", str(evidence), "--create-authorization", str(prior)]
    assert main(["preview-root-sync", *sync, "--writer-uid", "sync-writer"]) == 0
    target.plan = json.loads(capsys.readouterr().out)
    target.install(target.plan["replacePolicies"]["items"])
    decision = directory / "sync.json"
    decision.write_text(json.dumps(target.plan["replacePolicies"]))
    command = [
        "sync-root",
        *sync,
        "--authorization",
        str(decision),
        "--writer-kubeconfig",
        str(directory / "sync-writer"),
    ]
    return target, command, row, key, decision


@pytest.mark.parametrize("checkout", [release_with_due_root_input], indirect=True)
def test_stale_root_owner_evidence_stops_dispatch(reviewed_sync, capsys, tmp_path):
    destination, command, row, key, _ = reviewed_sync
    install_claim(tmp_path, row, key, claims={"iat": 1, "exp": 2})
    refused(command, capsys, "root stage evidence is blocked")
    assert not destination.patch_attempts


@pytest.mark.parametrize("checkout", [release_with_due_root_input], indirect=True)
def test_native_operation_recovers_without_second_patch(reviewed_sync, capsys):
    destination, command, _, _, _ = reviewed_sync
    assert main(command) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["submission"] == "attempted" and first["rootUid"] == "original-uid"
    assert main(command) == 0
    retry = json.loads(capsys.readouterr().out)
    assert retry == {**first, "submission": "none"}
    assert len(destination.patch_attempts) == 1


@pytest.mark.parametrize("checkout", [release_with_due_root_input], indirect=True)
@pytest.mark.parametrize(
    "change",
    [
        "foreign-member",
        "foreign-namespace",
        "enrolled-writer",
        "policy-generation",
        "reviewed-operation",
    ],
)
def test_failed_preconditions_do_not_patch(reviewed_sync, capsys, change):
    destination, command, _, _, decision = reviewed_sync
    if change in {"foreign-member", "foreign-namespace"}:
        kind = "Namespace" if change == "foreign-namespace" else "Application"
        member = deepcopy(
            next(item for item in destination.plan["adds"] if item["kind"] == kind)
        )
        member["metadata"]["uid"] = "foreign"
        destination.resources[member["metadata"]["name"]] = json.dumps(member).encode()
    if change == "enrolled-writer":
        command[-1] = str(destination.path / "writer")
    if change == "policy-generation":
        for guard in destination.guards.values():
            if guard["kind"].endswith("Binding"):
                guard["metadata"]["generation"] += 1
    if change == "reviewed-operation":
        value = json.loads(decision.read_bytes())
        value["items"][0]["spec"]["validations"][0]["expression"] = "true"
        decision.write_text(json.dumps(value))
    refused(
        command,
        capsys,
        {
            "foreign-member": "foreign or ambiguous",
            "foreign-namespace": "foreign or ambiguous",
            "enrolled-writer": "unexpected root sync writer",
            "policy-generation": "changed since the reviewed transition",
            "reviewed-operation": "does not match",
        }[change],
    )
    assert not destination.patch_attempts
