"""Public installed preparation boundary and disposable submission controls."""

import json
from pathlib import Path
import subprocess
import uuid

import pytest
import yaml

from handoff.cli import main
from handoff.models import Record
from migration_wire import stored_job
from inputs.fixtures import enrolled as enrolled, lab as lab
from activation.stage import (
    CA,
    checkout as checkout,
    staged_release,
)

NAME = "perfeng-checkout-439-database-roles"
ATTEMPT = "b6df62b1-e53a-417e-9f4f-4b112b19c167"


def role_release():
    value = staged_release()
    for step in ("database-roles", "keycloak-database"):
        path = Path(__file__).parents[2] / f"release/preparation/{step}.yaml"
        job = yaml.safe_load(path.read_text())
        pod = job["spec"]["template"]["spec"]
        pod["containers"][0]["env"] = []
        pod["volumes"][0]["configMap"] = {"name": CA}
        value.native.append(
            Record(
                "named-preparation", value.revision, "preparation", "perf-platform", job
            )
        )
    return value


@pytest.fixture
def roles(enrolled):
    _, command, _, _, _ = enrolled
    return ["database-roles", *command[1:], "--attempt", ATTEMPT]


@pytest.mark.parametrize("checkout", [role_release], indirect=True)
def test_installed_roles_refuses_submission_after_valid_preview(
    roles, capsys, monkeypatch
):
    previews = []
    for step in ("database-roles", "keycloak-database"):
        assert main([step, *roles[1:]]) == 0
        preview = json.loads(capsys.readouterr().out)
        assert preview["job"]["metadata"]["name"] == "perfeng-checkout-439-" + step
        policy, binding, *_ = preview["admission"]
        assert binding["spec"]["paramRef"]["name"] == step + "-dispatch"
        assert step + "-writer" in policy["spec"]["validations"][0]["expression"]
        previews.append(preview)
    assert previews[0]["memberDigest"] != previews[1]["memberDigest"]
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_k: pytest.fail("unexpected request during held submission"),
    )
    for step in ("database-roles", "keycloak-database"):
        assert main([step, *roles[1:], "--submit"]) == 1
        assert "held outside disposable qualification" in capsys.readouterr().err


@pytest.mark.parametrize("checkout", [role_release], indirect=True)
@pytest.mark.parametrize(
    "change", ["complete", "absent", "foreign", "mutated", "incomplete", "withdrawn"]
)
def test_original_roles_job_observation(roles, change, capsys, monkeypatch):
    assert main(roles) == 0
    preview = json.loads(capsys.readouterr().out)
    uid = str(uuid.uuid4())
    job = defaulted_job(preview, uid, change)
    docs = {d["metadata"]["name"] + d["kind"]: d for d in preview["admission"]}
    original = subprocess.run

    def transport(argv, **kwargs):
        if argv[0] != "kubectl" or "get" not in argv:
            return original(argv, **kwargs)
        idx = argv.index("get")
        resource, name = argv[idx + 1 : idx + 3]
        if resource == "--raw":
            assert name == f"/apis/batch/v1/namespaces/perf-platform/jobs/{NAME}"
            body = b"" if change == "absent" else json.dumps(job).encode()
        else:
            kind = (
                "ValidatingAdmissionPolicyBinding"
                if "bindings" in resource
                else "ValidatingAdmissionPolicy"
            )
            obj = docs[name + kind]
            obj["metadata"].update(uid="guard", generation=1)
            obj["status"] = {"observedGeneration": 1, "typeChecking": {}}
            body = b"" if change == "withdrawn" else json.dumps(obj).encode()
        return subprocess.CompletedProcess(argv, 0, stdout=body)

    monkeypatch.setattr(subprocess, "run", transport)
    assert main(
        [*roles, "--recover-uid", str(uuid.uuid4()) if change == "foreign" else uid]
    ) == int(change != "complete")
    out = capsys.readouterr().out
    if change == "complete":
        assert json.loads(out)["observedUid"] == uid
    else:
        assert not out


def defaulted_job(preview, uid, change):
    job = stored_job(preview["job"], uid)
    template = job["spec"]["template"]
    del template["metadata"]["creationTimestamp"], template["spec"]["serviceAccount"]
    for field in ("job-name", "batch.kubernetes.io/job-name"):
        template["metadata"]["labels"][field] = NAME
    c = template["spec"]["containers"][0]
    c["imagePullPolicy"] = "IfNotPresent"
    if change == "mutated":
        c["command"] = ["false"]
    if change == "incomplete":
        job["status"] = {}
    return job
