"""Exercise the distribution entry point with two independent recording API servers."""

from copy import deepcopy
from hashlib import sha256
from importlib.metadata import distribution
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from checkout_fixtures import project_for
from handoff.cli import main
from .argo import SyncDestination
from .stage import (
    Destination,
    checkout as checkout_fixture,
    recording_processes,
)

from .session import save, enroll
from installer.reader import IMAGE, installation_release

checkout = checkout_fixture


def candidate():
    selected = installation_release()
    app = deepcopy(selected.graph[0])
    app.manifest["metadata"]["name"] = "control"
    selected.graph.append(app)
    selected.applications.append(
        {**selected.applications[1], "name": "control", "stage": "workloads"}
    )
    for kind in ("Role", "RoleBinding"):
        selected.graph.append(
            selected.graph[1]._replace(
                application="control",
                stage="workloads",
                manifest={
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": kind,
                    "metadata": {"namespace": "perf-generators", "name": "controller"},
                },
            )
        )
    selected.graph.append(
        app._replace(
            manifest={
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": "owned"},
            }
        )
    )
    return selected


def setup_session(session, checkout, monkeypatch, capsys):
    source = Path(checkout[0])
    session.mkdir(mode=0o700)
    for name in ("anonymous", "enrollment"):
        shutil.copytree(
            source,
            session / name,
            symlinks=True,
            ignore=shutil.ignore_patterns("one", "two"),
        )
    observer = Destination()
    observer.cluster_uid = "00000000-0000-0000-0000-00000000000" + (
        "1" if session.name == "one" else "2"
    )
    recording_processes(monkeypatch, observer)
    target = SyncDestination(session, subprocess.run)
    target.cluster_uid = observer.cluster_uid
    monkeypatch.setattr(subprocess, "run", target.run)
    registration = enroll(session, observer.cluster_uid, checkout[1])
    args = ["preview-root", *checkout, "--registration", registration]
    assert main(args) == 0
    project = project_for(json.loads(capsys.readouterr().out)["root"]["desired"])
    project["metadata"]["uid"] = "project-uid"
    target.save_project(project)
    outcome = session / "enrollment/activation.json"
    record = json.loads(outcome.read_bytes())
    for name, extra in [
        ("vacancy", {"target": "perfeng/" + session.name + "-disposable"}),
        ("image-reader", {"image": IMAGE}),
    ]:
        receipt = save(
            session / (name + ".json"),
            dict(checked=name, descriptor=checkout[1], result="passed", **extra),
        )
        record[name + "Sha256"] = sha256(receipt.read_bytes()).hexdigest()
    save(
        outcome,
        {
            **record,
            "observerUid": "observer-uid",
            "spec": project["spec"],
        },
    )
    assert main([*args, "--hold-project-uid", "project-uid"]) == 0
    target.install_hold(json.loads(capsys.readouterr().out)["admission"]["items"])
    return target, project


def invoke(session, capsys, command, *, fail=False):
    entry = next(
        e
        for e in distribution("perfeng-handoff").entry_points
        if e.name == "perfeng-install"
    )
    before = set(session.iterdir())
    status = entry.load()([command, str(session)])
    assert set(session.iterdir()) == before
    result = capsys.readouterr()
    assert status == int(fail), result.err
    return result.err if fail else json.loads(result.out)


def proceed(session, target, capsys):
    files = session / "activation"
    decision = invoke(session, capsys, "preview-root")["replaceApplicationPolicy"]
    assert not target.submissions
    save(files / "create.json", decision)
    target.install([decision])
    first = invoke(session, capsys, "create-root")
    assert first["rootUid"] == "original-uid" and first["sync"] == "held"
    assert invoke(session, capsys, "create-root") == {**first, "submission": "none"}
    assert len(target.submissions) == 1
    target.plan = invoke(session, capsys, "preview-root-sync")
    assert not target.patch_attempts
    grant = target.plan["replacePolicies"]
    target.install(grant["items"])
    save(files / "sync.json", grant)
    synced = invoke(session, capsys, "sync-root")
    assert synced["rootUid"] == first["rootUid"] and synced["foundationSync"] == "held"
    assert {m["kind"] for m in synced["members"]} == {"Application", "Namespace"}
    assert invoke(session, capsys, "sync-root") == {**synced, "submission": "none"}
    assert len(target.patch_attempts) == 1


@pytest.mark.parametrize("checkout", [candidate], indirect=True, ids=["approved"])
def test_recover_activation(checkout, tmp_path, monkeypatch, capsys, record_property):
    if site := os.environ.get("INSTALLER_SITE"):
        from importlib.resources import files

        assert Path(str(files("handoff"))).is_relative_to(site)
        assert Path(distribution("perfeng-handoff").locate_file("")).is_relative_to(
            site
        )
    for name in ("one", "two"):
        with monkeypatch.context() as patch:
            session = tmp_path / name
            target, project = setup_session(session, checkout, patch, capsys)
            report = invoke(session, capsys, "compare-project")
            assert report["matches"] and report["desired"]["root"] == project["spec"]
            scope = report["desired"]["workloads"]
            assert {d["namespace"] for d in scope["destinations"]} == {
                "perf-platform",
                "perf-generators",
            }
            assert {"Role", "RoleBinding"} <= {
                r["kind"] for r in scope["namespaceResourceWhitelist"]
            }
            assert report["desired"]["foundations"] != scope
            proceed(session, target, capsys)
            for phase in ("foundations", "workloads"):
                verify_transition(session, target, project, phase, capsys)
    for command in ("create-root", "sync-root"):
        record_property("adapter", command)
    record_property("revision", os.environ.get("GITHUB_SHA", "local"))


def verify_transition(session, target, project, phase, capsys):
    spec = invoke(session, capsys, "compare-project")["desired"][phase]
    binding = session / "enrollment/activation.json"
    save(binding, {**json.loads(binding.read_bytes()), "phase": phase, "spec": spec})
    assert not invoke(session, capsys, "compare-project")["matches"]
    project["spec"] = spec
    target.save_project(project)
    assert invoke(session, capsys, "compare-project")["matches"]
    invoke(session, capsys, "sync-root", fail=True)
    assert len(target.patch_attempts) == 1


def change_review(session, fault):
    path = session / "enrollment/activation.json"
    review = json.loads(path.read_bytes())
    if fault == "observer":
        review["observerUid"] = "different"
    elif fault == "plan name":
        name = b"perfeng-one-disposable"
        (session / "activation/saved.tfplan").write_bytes(name)
        review["appliedPlanSha256"] = sha256(name).hexdigest()
    else:
        name = "vacancy" if fault == "vacancy" else "image-reader"
        receipt = session / (name + ".json")
        change = (
            {"target": "perfeng/other-disposable"}
            if fault == "vacancy"
            else {"image": "other"}
        )
        save(receipt, {**json.loads(receipt.read_bytes()), **change})
        if fault != "reader":
            review[name + "Sha256"] = sha256(receipt.read_bytes()).hexdigest()
    save(path, review)


def change_binding(session, target, project, fault):
    if fault in ("reader", "vacancy", "observer", "plan name", "wrong image"):
        change_review(session, fault)
    elif fault == "live uid":
        target.cluster_uid = "other"
    elif fault == "expired":
        base = session / "enrollment"
        shutil.copyfile(base / "expired-policy.dsse.json", base / "policy.dsse.json")
    elif fault == "infrastructure":
        record = session / "enrollment/first-create" / (target.cluster_uid + ".json")
        record.write_bytes(record.read_bytes() + b" ")
    elif fault == "plan":
        (session / "activation/saved.tfplan").write_bytes(b"other")
    elif fault == "registration":
        path = session / "workloads/registration.json"
        save(
            path,
            {**json.loads(path.read_bytes()), "context": "kind-perfeng-two-disposable"},
        )
    elif fault in ("server", "certificate-authority-data"):
        path = session / "activation/creator.kubeconfig"
        config = json.loads(path.read_bytes())
        config["clusters"][0]["cluster"][fault] = "changed"
        save(path, config)
    else:
        if fault == "missing":
            del project["spec"]["sourceRepos"]
        elif fault == "roles":
            project["spec"]["roles"] = [{"name": "excess"}]
        else:
            project["metadata"][fault] = "other"
        target.save_project(project)


@pytest.mark.parametrize("checkout", [candidate], indirect=True)
@pytest.mark.parametrize(
    "fault",
    [
        "reader",
        "wrong image",
        "vacancy",
        "observer",
        "plan name",
        "infrastructure",
        "registration",
        "plan",
        "server",
        "certificate-authority-data",
        "live uid",
        "uid",
        "ownerReferences",
        "deletionTimestamp",
        "missing",
        "roles",
        "expired",
    ],
)
def test_changed_binding_stops_approved_create(
    checkout, tmp_path, monkeypatch, capsys, fault
):
    session = tmp_path / "one"
    target, project = setup_session(session, checkout, monkeypatch, capsys)
    decision = invoke(session, capsys, "preview-root")["replaceApplicationPolicy"]
    save(session / "activation/create.json", decision)
    target.install([decision])
    change_binding(session, target, project, fault)
    if fault in ("roles", "missing"):
        assert not invoke(session, capsys, "compare-project")["matches"]
    message = invoke(session, capsys, "create-root", fail=True)
    assert "refused" in message
    reasons = {
        "expired": "freshness",
        "reader": "reviewed image-reader",
        "wrong image": "approved image",
        "vacancy": "original target",
        "plan name": "target identifier",
        "observer": "enrolled observer",
        "plan": "plan differs",
        "live uid": "registered UID",
    }
    if fault in reasons:
        assert reasons[fault] in message
    assert not target.submissions and not target.patch_attempts
