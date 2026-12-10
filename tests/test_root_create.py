"""Root creation through the installer using retained, approved acquisition output."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess

import pytest
import yaml

from handoff.cli import main
from test_public_installer import acquire_fixture_checkout, register_target

CREATOR = "system:serviceaccount:argocd:checkout-root-creator"
ATTEMPT = "perfeng.io/root-create-attempt"
FIXTURES = Path(__file__).resolve().parents[1] / "qualification/checkout-hold"


def project_for(root):
    spec = root["spec"]
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "AppProject",
        "metadata": {"name": spec["project"], "namespace": "argocd"},
        "spec": {
            "sourceRepos": [spec["source"]["repoURL"]],
            "destinations": [spec["destination"]],
            "clusterResourceWhitelist": [{"group": "", "kind": "Namespace"}],
            "namespaceResourceWhitelist": [
                {"group": "argoproj.io", "kind": "Application"}
            ],
        },
    }


class Destination:
    """Record dispatch and expose the persisted state through named reads."""

    def __init__(self, path, resources, observe):
        self.path = path
        self.resources = resources
        self.observe = observe
        self.guards = {}
        self.root = None
        self.actor = {"username": CREATOR, "uid": "writer-uid"}
        self.effect = True
        self.submissions = []

    def run(self, args, **kwargs):
        if args[0] != "kubectl":
            return self.observe(args, **kwargs)
        verb = args[6]
        if verb == "create":
            self.submit(args, kwargs["input"])
        if verb == "auth":
            document = {"status": {"userInfo": self.actor}}
        elif args[7].startswith("validatingadmission"):
            document = self.guards[("bindings." in args[7], args[8])]
        elif self.root and args[8] == self.root["metadata"]["name"]:
            document = self.root
        else:
            args[2] = str(self.path / "kubeconfig")
            return self.observe(args, **kwargs)
        return subprocess.CompletedProcess(
            args, 0, stdout=json.dumps(document).encode()
        )

    def submit(self, args, body):
        request = json.loads(body)
        self.submissions.append(request)
        assert args[2] == str(self.path / "writer")
        assert args[7:11] == [
            "--raw",
            "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications",
            "-f",
            "-",
        ]
        if self.effect:
            self.root = deepcopy(request)
            self.root["metadata"]["uid"] = "original-uid"
        raise subprocess.TimeoutExpired("kubectl", 12)

    def save_project(self, project):
        self.resources[project["metadata"]["name"]] = json.dumps(project).encode()

    def install_hold(self, policies):
        for index, item in enumerate(deepcopy(policies)):
            binding = index % 2 == 1
            item["metadata"].update(
                uid=f"guard-{index}", resourceVersion="5", generation=1
            )
            if not binding:
                item["status"] = {"observedGeneration": 1, "typeChecking": {}}
                item["spec"]["matchConstraints"]["matchPolicy"] = "Equivalent"
            self.guards[(binding, item["metadata"]["name"])] = item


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
    grant.write_text(json.dumps(transition["createAuthorization"]))
    replacement = transition["replaceApplicationPolicy"]
    active = destination.guards[False, replacement["metadata"]["name"]]
    active["spec"] = replacement["spec"]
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


def refused(command, capsys, reason):
    assert main(command) == 1
    result = capsys.readouterr()
    assert reason in result.err and not result.out


@pytest.mark.integration
def test_create_recovers_unacknowledged_effect_and_does_not_resubmit(
    authorized, capsys
):
    destination, command, *_ = authorized
    assert main(command) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["rootUid"], result["submission"], result["sync"]) == (
        "original-uid",
        "unacknowledged",
        "held",
    )
    assert (
        destination.submissions[0]["metadata"]["annotations"][ATTEMPT]
        == result["attempt"]
    )
    assert main(command) == 0
    assert json.loads(capsys.readouterr().out) == {**result, "submission": "none"}
    assert len(destination.submissions) == 1


@pytest.mark.integration
def test_create_stops_after_unacknowledged_request_without_effect(authorized, capsys):
    destination, command, *_ = authorized
    destination.effect = False
    refused(command, capsys, "no verified effect")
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
    grant.write_text(
        json.dumps({**json.loads(original), "previewDigest": "sha256:" + "0" * 64})
    )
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
    active["metadata"]["generation"] = 2
    refused(command, capsys, "checkout guard")
    active["metadata"]["generation"] = 1
    active["metadata"]["uid"] = "replacement-guard"
    refused(command, capsys, "guard identity changed")
    active["metadata"]["uid"] = "guard-0"
    binding = destination.guards[True, active["metadata"]["name"]]
    binding["spec"]["validationActions"] = ["Warn"]
    refused(command, capsys, "checkout guard")
    assert not destination.submissions


def test_create_grant_is_separate_and_reuses_only_the_namespaced_create_role():
    identity = list(yaml.safe_load_all((FIXTURES / "root-creator.yaml").read_text()))
    account, role, binding = identity
    assert account["automountServiceAccountToken"] is False
    assert role["rules"] == [
        {
            "apiGroups": [""],
            "resources": ["namespaces"],
            "resourceNames": ["kube-system"],
            "verbs": ["get"],
        }
    ]
    grant = yaml.safe_load((FIXTURES / "root-create-grant.yaml").read_text())
    assert grant["kind"] == "RoleBinding" and grant["metadata"]["namespace"] == "argocd"
    assert (
        grant["subjects"]
        == binding["subjects"]
        == [
            {
                "kind": "ServiceAccount",
                "name": "checkout-root-creator",
                "namespace": "argocd",
            }
        ]
    )
    assert grant["roleRef"]["kind"] == "Role"
    assert grant["roleRef"]["name"] == "checkout-root-create"
