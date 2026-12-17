"""Root creation through the installer using retained, approved acquisition output."""

from copy import deepcopy
from hashlib import sha256
import json
import subprocess

import pytest
import yaml

from handoff.cli import main
from checkout_fixtures import (
    CHECKOUT_MANIFESTS,
    acquire_fixture_checkout,
    native_owner,
    project_for,
    register_target,
)

from .target import Destination, refused, resume_root


@pytest.fixture
def proposed(tmp_path, monkeypatch, capsys):
    status, directory, descriptor = acquire_fixture_checkout(tmp_path, monkeypatch)
    assert status == 0, capsys.readouterr().err
    capsys.readouterr()
    registration, _, resources = register_target(tmp_path, monkeypatch, lambda: None)
    arguments = [
        str(directory),
        descriptor,
        "--registration",
        str(registration),
        "--checkout-enrollment",
        str(tmp_path),
    ]
    assert main(["preview-root", *arguments]) == 0
    root = json.loads(capsys.readouterr().out)["root"]["desired"]
    destination = Destination(tmp_path, resources, subprocess.run)
    project = project_for(root)
    project["metadata"]["uid"] = "project-uid"
    destination.save_project(project)
    hold = ["preview-root", *arguments, "--hold-project-uid", "project-uid"]
    assert main(hold) == 0
    base = json.loads(capsys.readouterr().out)["admission"]["items"]
    destination.install_hold(base)
    monkeypatch.setattr(subprocess, "run", destination.run)
    return (
        destination,
        [*hold, "--create-writer-uid", "writer-uid"],
        arguments,
        root,
        project,
    )


@pytest.fixture
def authorized(proposed, tmp_path, capsys):
    destination, render, arguments, root, project = proposed
    assert main(render) == 0
    transition = json.loads(capsys.readouterr().out)
    assert not destination.submissions
    grant = tmp_path / "authorization.json"
    replacement = transition["replaceApplicationPolicy"]
    assert replacement["apiVersion"] == "admissionregistration.k8s.io/v1"
    assert replacement["kind"] == "ValidatingAdmissionPolicy"
    assert "createAuthorization" not in transition
    grant.write_text(json.dumps(replacement))
    active = destination.guards[False, replacement["metadata"]["name"]]
    active["spec"] = replacement["spec"]
    active["metadata"].update(replacement["metadata"])
    # The API assigns the installed revision after the CAS replacement succeeds.
    active["metadata"].update(resourceVersion="6", generation=2)
    active["status"]["observedGeneration"] = 2
    writer = tmp_path / "writer"
    writer.touch()
    command = [
        "create-root",
        *arguments,
        "--authorization",
        str(grant),
        "--writer-kubeconfig",
        str(writer),
    ]
    return destination, command, root, project, active


@pytest.mark.integration
def test_create_recovers_unacknowledged_effect_and_does_not_resubmit(
    authorized, capsys, tmp_path, record_property
):
    destination, command, root, *_ = authorized
    expected = deepcopy(root)
    expected["metadata"]["ownerReferences"] = [native_owner("writer-uid")]
    wire = (
        json.dumps(expected, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    ).encode()
    assert destination.root is None and not destination.submissions
    assert main(command) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["rootUid"], result["submission"], result["sync"]) == (
        "original-uid",
        "unacknowledged",
        "held",
    )
    owner = native_owner("writer-uid")
    assert result["ownerReference"] == owner
    assert destination.request_bytes == [wire]
    assert destination.submissions == [expected]
    observed = destination.root
    assert observed == {
        **expected,
        "metadata": {**expected["metadata"], "uid": result["rootUid"]},
    }
    before = len(destination.submissions)
    recovered, reads = resume_root(destination, tmp_path / "fresh", command)
    assert recovered == {**result, "submission": "none"}
    assert (str(tmp_path / "kubeconfig"), result["root"]) in reads
    record_property(
        "recovery",
        json.dumps(
            {
                "descriptor": command[2],
                "requestSha256": sha256(wire).hexdigest(),
                "initial": result,
                "resume": recovered,
                "requests": len(destination.submissions),
                "effects": int(observed is not None),
                "resumeCreates": len(destination.submissions) - before,
            },
            sort_keys=True,
        ),
    )
    assert len(destination.submissions) == 1


@pytest.mark.integration
@pytest.mark.parametrize("reply", ["lost", "acknowledged"])
def test_create_stops_without_independent_observation(authorized, capsys, reply):
    destination, command, *_ = authorized
    destination.effect = False
    destination.acknowledge = reply == "acknowledged"
    refused(
        command,
        capsys,
        "no verified effect; keep sync held and retry only under current authorization",
    )
    assert len(destination.submissions) == 1


@pytest.mark.integration
@pytest.mark.parametrize("missing", ["uid", "ownerReferences"])
def test_recovery_requires_complete_observed_identity(authorized, capsys, missing):
    destination, command, *_ = authorized
    assert main(command) == 0
    capsys.readouterr()
    del destination.root["metadata"][missing]
    refused(command, capsys, "keep sync held and ask Operations to reconcile")
    assert len(destination.submissions) == 1


@pytest.mark.integration
def test_foreign_root_blocks_both_proposal_and_create(proposed, authorized, capsys):
    destination, render, _, root, _ = proposed
    _, command, *_ = authorized
    destination.root = deepcopy(root)
    destination.root["metadata"]["uid"] = "foreign-uid"
    refused(command, capsys, "root ownership or state is ambiguous")
    refused(render, capsys, "checkout guard")
    assert not destination.submissions


@pytest.mark.integration
def test_create_refuses_changes_to_approved_scope(authorized, tmp_path, capsys):
    destination, command, _, project, _ = authorized
    grant = tmp_path / "authorization.json"
    original = grant.read_text()
    modified = json.loads(original)
    annotations = modified["metadata"]["annotations"]
    annotations["perfeng.io/descriptor"] = "sha256:" + "0" * 64
    grant.write_text(json.dumps(modified))
    refused(command, capsys, "approved preview changed")
    grant.write_text(original)
    project["metadata"]["uid"] = "replacement-project"
    destination.save_project(project)
    refused(command, capsys, "project enrollment mismatch")
    registration = tmp_path / "registration.json"
    registration.write_text(
        json.dumps({**json.loads(registration.read_text()), "kubeSystemUid": "other"})
    )
    refused(command, capsys, "differs from registered UID")
    assert not destination.submissions


@pytest.mark.integration
@pytest.mark.parametrize(
    "change", ["unexpected-policy-field", "changed-installed-pin", "legacy-record"]
)
def test_create_requires_reviewed_policy_object(authorized, capsys, tmp_path, change):
    destination, command, _, _, installed = authorized
    path = tmp_path / "authorization.json"
    original = json.loads(path.read_bytes())
    reason = "approved preview changed"
    if change == "unexpected-policy-field":
        path.write_text(json.dumps({**original, "unexpected": True}))
    elif change == "changed-installed-pin":
        installed["metadata"]["annotations"]["perfeng.io/descriptor"] = "other"
    else:
        path.write_text(
            json.dumps({"schemaVersion": 1, "previewDigest": "sha256:" + "0" * 64})
        )
        reason = "invalid reviewed admission policy"
    refused(command, capsys, reason)
    assert not destination.submissions


@pytest.mark.integration
def test_create_refuses_stale_release_approval_and_alternate_actor(
    authorized, tmp_path, capsys
):
    destination, command, *_ = authorized
    destination.actor["uid"] = "alternate-actor"
    refused(command, capsys, "unexpected root creator")
    destination.actor["uid"] = "writer-uid"
    (tmp_path / "policy.dsse.json").write_bytes(
        (tmp_path / "expired-policy.dsse.json").read_bytes()
    )
    refused(command, capsys, "freshness")
    assert not destination.submissions


@pytest.mark.integration
def test_create_refuses_changed_recreated_or_unobserved_guard(authorized, capsys):
    destination, command, _, _, active = authorized
    active["metadata"]["generation"] = 3
    refused(command, capsys, "checkout guard")
    active["metadata"]["generation"] = 2
    active["metadata"]["uid"] = "replacement-guard"
    refused(command, capsys, "guard identity changed")
    active["metadata"]["uid"] = "guard-0"
    binding = destination.guards[True, active["metadata"]["name"]]
    binding["spec"]["validationActions"] = ["Warn"]
    refused(command, capsys, "checkout guard")
    assert not destination.submissions


@pytest.mark.integration
@pytest.mark.parametrize("binding_changed", [False, True])
def test_create_refuses_intervening_guard_edits_after_spec_restoration(
    authorized, capsys, binding_changed
):
    destination, command, _, _, active = authorized
    guard = destination.guards[binding_changed, active["metadata"]["name"]]
    # Two spec replacements can restore identical content under the original UID.
    guard["metadata"]["generation"] += 2
    if not binding_changed:
        guard["status"]["observedGeneration"] = guard["metadata"]["generation"]
    refused(command, capsys, "approved preview changed")
    assert not destination.submissions


@pytest.mark.integration
@pytest.mark.parametrize(
    "field, value",
    [("server", "https://127.0.0.1:6444"), ("certificate-authority-data", "b3RoZXI=")],
)
def test_create_requires_registered_writer_connection(authorized, capsys, field, value):
    destination, command, *_ = authorized
    destination.writer_server[field] = value
    refused(command, capsys, "writer connection differs from the registered target")
    assert not destination.submissions


@pytest.mark.integration
def test_recovery_refuses_different_serviceaccount_uid(authorized, capsys):
    destination, command, *_ = authorized
    assert main(command) == 0
    capsys.readouterr()
    destination.root["metadata"]["ownerReferences"] = [native_owner("different-uid")]
    refused(command, capsys, "root ownership or state is ambiguous")
    assert len(destination.submissions) == 1


def test_create_grant_is_separate_and_reuses_only_the_namespaced_create_role():
    account = yaml.safe_load((CHECKOUT_MANIFESTS / "root-creator.yaml").read_text())
    role, binding = yaml.safe_load_all(
        (CHECKOUT_MANIFESTS / "root-create-target-identity-read.yaml").read_text()
    )
    creator_metadata = {"name": "checkout-root-creator", "namespace": "argocd"}
    assert (account["kind"], account["metadata"]) == (
        "ServiceAccount",
        creator_metadata,
    )
    assert account["automountServiceAccountToken"] is False
    identity_metadata = {"name": "checkout-root-target-identity"}
    assert (role["kind"], role["metadata"]) == ("ClusterRole", identity_metadata)
    assert (binding["kind"], binding["metadata"]) == (
        "ClusterRoleBinding",
        identity_metadata,
    )
    assert binding["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "ClusterRole",
        "name": "checkout-root-target-identity",
    }
    assert role["rules"] == [
        {
            "apiGroups": [""],
            "resources": ["namespaces"],
            "resourceNames": ["kube-system"],
            "verbs": ["get"],
        }
    ]
    grant = yaml.safe_load((CHECKOUT_MANIFESTS / "root-create-grant.yaml").read_text())
    assert (grant["kind"], grant["metadata"]) == ("RoleBinding", creator_metadata)
    assert (
        grant["subjects"]
        == binding["subjects"]
        == [{"kind": "ServiceAccount", **creator_metadata}]
    )
    assert grant["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": "checkout-root-create",
    }
