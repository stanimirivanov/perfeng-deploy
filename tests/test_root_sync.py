"""Exercise the protected root sync through the shipped CLI and verified stages."""

from copy import deepcopy
import json
import subprocess
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec

import pytest

from checkout_fixtures import project_for
from handoff.cli import main
from test_root_create import (
    CREATOR,
    Destination as CreateDestination,
    refused,
)
from test_stage_verifier import (
    CA,
    Destination,
    enroll_keys,
    install_claim,
    kubeconfig,
    recording_processes,
    staged_release,
    verdict,
)

from test_stage_verifier import checkout as checkout_fixture

checkout = checkout_fixture

SYNC = "system:serviceaccount:argocd:checkout-root-sync"
TRACK = "argocd.argoproj.io/tracking-id"


def release_with_due_root_input():
    candidate = staged_release()
    for row in candidate.deliveries["inputs"]:
        if row["name"] == CA:
            row["stage"] = "root"
    candidate.graph.append(
        candidate.graph[0]._replace(
            manifest={
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": "new-owned-namespace"},
            }
        )
    )
    return candidate


def reply(args, doc):
    raw = json.dumps(doc).encode() if doc is not None else b""
    return subprocess.CompletedProcess(args, 0, stdout=raw)


class SyncDestination(CreateDestination):
    def __init__(self, path, observe):
        super().__init__(path, {}, observe)
        self.members = {}
        self.patch_attempts = []
        self.apply_effect = True

    def run(self, args, **kwargs):
        if args[0] != "kubectl":
            return self.observe(args, **kwargs)
        mode = args[6]
        if mode == "config":
            return self.observe(args, **kwargs)
        if mode == "patch":
            self.patch_attempts.append(json.loads(kwargs["input"]))
            assert (
                self.root["metadata"]["resourceVersion"]
                == self.patch_attempts[-1][1]["value"]
            )
            if self.apply_effect:
                self.complete(self.patch_attempts[-1][-1]["value"])
            raise subprocess.TimeoutExpired("kubectl", 12)
        if mode == "auth":
            identity = (
                {"username": SYNC, "uid": "sync-writer"}
                if Path(args[2]).name == "sync-writer"
                else {"username": CREATOR, "uid": "writer-uid"}
            )
            return reply(args, {"status": {"userInfo": identity}})
        if mode == "create":
            try:
                self.submit(args, kwargs["input"])
            finally:
                self.root["metadata"]["resourceVersion"] = "77"
        if mode == "get":
            return self.get(args, **kwargs)
        return super().run(args, **kwargs)

    def get(self, args, **kwargs):
        kind, name = args[7:9]
        if kind == "serviceaccounts" and name != "checkout-root-creator":
            uid = "sync-writer" if name == "checkout-root-sync" else "controller-uid"
            return reply(
                args,
                {
                    "kind": "ServiceAccount",
                    "metadata": {
                        "name": name,
                        "namespace": "argocd",
                        "uid": uid,
                    },
                },
            )
        if kind.startswith("validatingadmission") or kind == "serviceaccounts":
            return super().run(args, **kwargs)
        if kind == "namespaces" and name == "kube-system":
            return reply(
                args,
                {"kind": "Namespace", "metadata": {"name": name, "uid": "registered"}},
            )
        if self.root and name == self.root["metadata"]["name"]:
            return reply(args, self.root)
        return subprocess.CompletedProcess(
            args, 0, stdout=self.resources.get(name, b"")
        )

    def complete(self, operation):
        self.root["status"] = {
            "operationState": {
                "phase": "Succeeded",
                "operation": operation,
                "startedAt": "2026-12-10T00:00:00Z",
                "syncResult": {
                    "revision": operation["sync"]["revision"],
                    "resources": [
                        {
                            "group": "argoproj.io"
                            if m["kind"] == "Application"
                            else "",
                            "kind": m["kind"],
                            "name": m["metadata"]["name"],
                            "status": "Synced",
                        }
                        for m in self.plan["adds"]
                    ],
                },
            }
        }
        for index, value in enumerate(self.plan["adds"]):
            resource = deepcopy(value)
            kind = resource["kind"]
            meta = resource["metadata"]
            group = "argoproj.io" if kind == "Application" else ""
            meta.update(uid=f"member-{index}")
            name = self.root["metadata"]["name"]
            meta.setdefault("annotations", {})[TRACK] = (
                f"{name}:{group}/{kind}:{meta.get('namespace') or self.root['spec']['destination']['namespace']}/{meta['name']}"
            )
            self.resources[meta["name"]] = json.dumps(resource).encode()

    def install(self, policies):
        for decision in policies:
            name = decision["metadata"]["name"]
            existing = self.guards[False, name]
            version = int(existing["metadata"]["generation"]) + 1
            existing["spec"] = decision["spec"]
            existing["metadata"].update(decision["metadata"], generation=version)
            existing["status"]["observedGeneration"] = version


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
    config = (tmp_path / "kubeconfig").read_bytes()
    for name in ("writer", "sync-writer"):
        (tmp_path / name).write_bytes(config)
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
