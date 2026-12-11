"""Verify the public publication API against the pinned source histories."""

import json
from copy import deepcopy
import os
import subprocess
from pathlib import Path
import pytest
import yaml
from handoff import publish, verify, compare, Refused
from handoff.cli import main
from handoff.errors import Code
from test_publication import ROOT, assert_reviewed_release, clone, git, snapshot

pytestmark = [pytest.mark.integration, pytest.mark.mutation]


def test_isolated_tools_and_reproducible_verification(tmp_path, monkeypatch, capfd):
    revision = git(ROOT, "rev-parse", "HEAD")
    run = subprocess.run
    children = set()
    checked_templates = []

    def inspected(args, **kwargs):
        env = kwargs["env"]
        assert env == {
            "PATH": os.environ["PATH"],
            "LANG": "C.UTF-8",
            "KUBECONFIG": os.devnull,
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        assert kwargs["timeout"] == 90
        assert kwargs["capture_output"] is True
        assert kwargs["check"] is True
        child = Path(args[0]).name
        assert child in {"git", "helm", "kubectl", "check-preparation-pod"}, args
        assert list(args[:2]) != ["git", "clone"], args
        children.add(child)
        if child == "check-preparation-pod":
            checked_templates.append(json.loads(kwargs["input"]))
        return run(args, **kwargs)

    monkeypatch.setattr(subprocess, "run", inspected)
    out = tmp_path / "publication"
    digest = publish(
        ROOT,
        revision,
        Path(os.environ["PERFENG_SOURCES"]),
        out,
        {"PATH": os.environ["PATH"], "GH_TOKEN": "canary", "EXTRA_CANARY": "canary"},
    )
    assert children == {"git", "helm", "kubectl", "check-preparation-pod"}
    assert_reviewed_release(out, revision, verify(out, digest))
    assert_checked_preparation_templates(out, checked_templates)
    assert compare(out, digest, out, digest) == {
        "added": [],
        "changed": [],
        "removed": [],
    }
    assert main(["verify", str(out), digest]) == 0
    assert capfd.readouterr().out.encode() == (out / "handoff.json").read_bytes()
    assert main(["compare", str(out), digest, str(out), digest]) == 0
    assert main(["--debug", "verify", str(out), "bad-digest"]) != 0
    assert Code.BUNDLE in capfd.readouterr().err
    with pytest.raises(Refused):
        publish(ROOT, revision, tmp_path, out, {})


def assert_checked_preparation_templates(out, checked_templates):
    index = json.loads((out / "payload.json").read_bytes())
    preparation = [
        json.loads((out / row["path"]).read_bytes())
        for row in index["members"]
        if row["owner"] == "installer"
    ]
    # The reviewed fixture in the caller establishes the Job identities. Match each
    # checker input to the exact rendered template from that retained Job.
    assert len(checked_templates) == 7
    assert checked_templates == [
        item["spec"]["template"] for item in preparation if item["kind"] == "Job"
    ]


def test_publication_uses_selected_job_template_and_stages_beside_destination(
    tmp_path, monkeypatch
):
    repo = next(
        parent
        for parent in Path(__file__).resolve().parents
        if (parent / ".git").exists()
    )
    source = tmp_path / "source"
    clone(repo, source, "HEAD")
    selection = source / "release" / "selection.json"
    selected = json.loads(selection.read_bytes())
    selected["runtimeTemplates"] = dict(
        deployment="control-plane",
        namespaceEnv="PERFENG_KUBERNETES_NAMESPACE",
        volume="registry",
        pathPrefix="jobs/checkout.json",
    )
    selection.write_text(json.dumps(selected))
    revision = snapshot(source)
    destination = tmp_path / "volume" / "release"
    destination.parent.mkdir()
    rename = Path.rename

    def on_destination_volume(staged, target):
        if target == destination:
            assert staged.is_relative_to(destination.parent)
            assert not destination.exists()
        return rename(staged, target)

    monkeypatch.setattr(Path, "rename", on_destination_volume)
    digest = publish(
        source, revision, Path(os.environ["PERFENG_SOURCES"]), destination, os.environ
    )
    handoff = verify(destination, digest)
    (uploader,) = [
        row
        for row in handoff["requirements"]
        if row["name"] == "perfeng-s3-uploader-auth"
    ]
    assert (uploader["namespace"], uploader["keys"], uploader["deadline"]) == (
        "perf-generators",
        ["access-key", "secret-key"],
        "run",
    )
    assert {(c["kind"], c["name"], c["namespace"]) for c in uploader["consumers"]} == {
        ("Job", "registry-checkout-", "perf-generators")
    }


@pytest.mark.parametrize(
    "change, diagnostic",
    [
        ("omit", "expected object for pinned input database-roles.sh"),
        ("digest", "pinned input digest mismatch"),
        ("path", "git failed; verify the pinned input and render tool"),
        ("namespace", "expected a value for namespace"),
        ("yaml", "invalid preparation manifest or input"),
        ("migration", "component image must select an immutable digest"),
    ],
)
def test_invalid_preparation_input_refuses_publication(tmp_path, change, diagnostic):
    repo = next(
        parent
        for parent in Path(__file__).resolve().parents
        if (parent / ".git").exists()
    )
    source = tmp_path / "source"
    clone(repo, source, "HEAD")
    preparation = source / "release/preparation"
    step = alter_preparation(preparation, change)
    output = tmp_path / "candidate"
    with pytest.raises(Refused) as refused:
        publish(
            source,
            snapshot(source),
            Path(os.environ["PERFENG_SOURCES"]),
            output,
            os.environ,
        )
    assert str(refused.value) == f"preparation step {step}: {diagnostic}"
    assert not output.exists()


@pytest.mark.parametrize(
    "change, diagnostic",
    [
        ("nonroot", "runAsNonRoot"),
        ("root-uid", "runAsUser"),
        ("missing-uid", "runAsUser"),
        ("userns-root", "must run as nonroot"),
        ("seccomp", "seccompProfile"),
        ("local-seccomp", "RuntimeDefault"),
        ("escalation", "allowPrivilegeEscalation"),
        ("drop-capabilities", "capabilities"),
        ("add-capability", "capabilities"),
        ("root-filesystem", "read-only root"),
        ("init-root-filesystem", "read-only root"),
        ("ephemeral-root-filesystem", "read-only root"),
        ("host-pid", "hostPID"),
        ("windows", "must use Linux"),
    ],
)
def test_insecure_preparation_pod_refuses_publication(
    tmp_path, preparation_source, change, diagnostic
):
    path = preparation_source / "release/preparation/database-roles.yaml"
    manifest = yaml.safe_load(path.read_text())
    weaken_preparation_pod(manifest["spec"]["template"]["spec"], change)
    path.write_text(yaml.safe_dump(manifest))
    assert_preparation_refusal(
        preparation_source, tmp_path / "candidate", "database-roles", diagnostic
    )


@pytest.mark.parametrize(
    "step, container_name", [("bucket", "aws-cli"), ("execution-registry", "analysis")]
)
def test_writable_preparation_root_filesystem_refuses_publication(
    tmp_path, preparation_source, step, container_name
):
    path = preparation_source / "release/preparation" / f"{step}.yaml"
    manifest = yaml.safe_load(path.read_text())
    (container,) = [
        entry
        for entry in manifest["spec"]["template"]["spec"]["containers"]
        if entry["name"] == container_name
    ]
    del container["securityContext"]["readOnlyRootFilesystem"]
    path.write_text(yaml.safe_dump(manifest))
    assert_preparation_refusal(
        preparation_source,
        tmp_path / "candidate",
        step,
        f"container {container_name}:.*read-only root",
    )


def test_preparation_pod_accepts_container_security_context(
    tmp_path, preparation_source
):
    path = preparation_source / "release/preparation/execution-registry.yaml"
    manifest = yaml.safe_load(path.read_text())
    pod = manifest["spec"]["template"]["spec"]
    defaults = pod.pop("securityContext")
    for container in pod["containers"]:
        container["securityContext"] = defaults | container["securityContext"]
    path.write_text(yaml.safe_dump(manifest))
    output = tmp_path / "candidate"
    digest = publish(
        preparation_source,
        snapshot(preparation_source),
        Path(os.environ["PERFENG_SOURCES"]),
        output,
        os.environ,
    )
    verify(output, digest)


@pytest.fixture
def preparation_source(tmp_path):
    source = tmp_path / "source"
    clone(ROOT, source, "HEAD")
    return source


def assert_preparation_refusal(source, output, step, diagnostic):
    with pytest.raises(Refused, match=f"preparation step {step}.*{diagnostic}"):
        publish(
            source,
            snapshot(source),
            Path(os.environ["PERFENG_SOURCES"]),
            output,
            os.environ,
        )
    assert not output.exists()


def weaken_preparation_pod(pod, change):
    context = pod["securityContext"]
    container = pod["containers"][0]
    security = container["securityContext"]
    missing_fields = {
        "nonroot": (context, "runAsNonRoot"),
        "missing-uid": (context, "runAsUser"),
        "seccomp": (context, "seccompProfile"),
        "escalation": (security, "allowPrivilegeEscalation"),
        "drop-capabilities": (security["capabilities"], "drop"),
        "root-filesystem": (security, "readOnlyRootFilesystem"),
    }
    if change in missing_fields:
        fields, field = missing_fields[change]
        del fields[field]
    elif change == "root-uid":
        context["runAsUser"] = 0
    elif change == "userns-root":
        pod["hostUsers"] = False
        security["runAsUser"] = 0
    elif change == "local-seccomp":
        security["seccompProfile"] = {"type": "Localhost", "localhostProfile": "local"}
    elif change == "add-capability":
        security["capabilities"]["add"] = ["NET_BIND_SERVICE"]
    elif change in {"init-root-filesystem", "ephemeral-root-filesystem"}:
        group = (
            "initContainers" if change.startswith("init-") else "ephemeralContainers"
        )
        helper = deepcopy(container)
        helper["name"] = "helper"
        del helper["securityContext"]["readOnlyRootFilesystem"]
        pod[group] = [helper]
    elif change == "host-pid":
        pod["hostPID"] = True
    elif change == "windows":
        pod["os"] = {"name": "windows"}
    else:
        raise AssertionError(change)


def alter_preparation(preparation, change):
    if change == "migration":
        path = preparation / "migration.yaml"
        manifest = yaml.safe_load(path.read_text())
        manifest["spec"]["template"]["spec"]["containers"][0]["image"] = (
            "example.invalid/control:latest"
        )
        path.write_text(yaml.safe_dump(manifest))
        return "migration"
    if change in {"namespace", "yaml"}:
        path = preparation / "database-roles.yaml"
        if change == "yaml":
            path.write_text("invalid: [")
        else:
            manifest = yaml.safe_load(path.read_text())
            manifest["metadata"].pop("namespace")
            path.write_text(yaml.safe_dump(manifest))
        return "database-roles"
    path = preparation / "inputs.json"
    pins = json.loads(path.read_bytes())
    if change == "omit":
        del pins["database-roles.sh"]
    elif change == "digest":
        pins["database-roles.sh"]["sha256"] = "0" * 64
    else:
        pins["database-roles.sh"]["path"] = "missing"
    path.write_text(json.dumps(pins))
    return "database-roles"
