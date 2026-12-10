"""Root review from retained bytes through the installer CLI."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from handoff.models import Record
from handoff.oci_release import build_layout
from test_oci_publication import release


@pytest.fixture
def preview(tmp_path, monkeypatch):
    inputs = release()
    inputs.selection["enrollmentProject"] = "perfeng-checkout-439"
    inputs.graph.append(
        Record(
            "root",
            inputs.revision,
            "root",
            "work",
            {"kind": "Namespace", "apiVersion": "v1", "metadata": {"name": "work"}},
        )
    )
    directory = tmp_path / "layout"
    digest = build_layout(inputs, directory)
    kubectl = tmp_path / "kubectl"
    state = tmp_path / "state.json"
    calls = tmp_path / "calls"
    kubectl.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"calls = Path({str(calls)!r})\n"
        "with calls.open('a') as f: f.write(json.dumps(sys.argv[1:])+'\\n')\n"
        f"rows = json.loads(Path({str(state)!r}).read_text())\n"
        "kind, name = sys.argv[sys.argv.index('get')+1:][:2]\n"
        "doc = rows.get(name)\n"
        "if doc == 'denied': sys.exit(1)\n"
        "if doc: print(json.dumps(doc))\n"
    )
    kubectl.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))

    config = tmp_path / "config"
    config.touch()
    registration = tmp_path / "registration.json"
    registration.write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "kubeconfig": str(config),
                "context": "test-target",
                "kubeSystemUid": "registered-uid",
            }
        )
    )

    def run(rows, expected=digest):
        state.write_text(json.dumps(rows))
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "handoff",
                "preview-root",
                directory,
                expected,
                "--registration",
                registration,
            ],
            capture_output=True,
        )

    return run, calls


def target():
    return {
        "kube-system": {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": "kube-system", "uid": "registered-uid"},
        }
    }


def test_absent_root_and_child_are_visible_without_mutation(preview):
    run, calls = preview
    result = run(target())
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["root"]["desired"]["spec"]["source"]["path"] == "root"
    assert report["root"]["observation"] == "absent"
    assert [(r["name"], r["observation"]) for r in report["children"]] == [
        ("service", "absent"),
        ("work", "absent"),
    ]
    assert report["project"]["observation"] == "absent"
    for line in calls.read_text().splitlines():
        args = json.loads(line)
        assert args[args.index("--context") + 1] == "test-target"
        assert Path(args[args.index("--kubeconfig") + 1]).name == "config"
        assert "get" in args
        assert set(args).isdisjoint({"apply", "patch", "create", "delete", "sync"})


def test_wrong_release_or_cluster_refused_before_graph_reads(preview):
    run, calls = preview
    assert run(target(), "sha256:" + "0" * 64).returncode == 1
    assert not calls.exists()
    assert run({}).returncode == 1
    assert len(calls.read_text().splitlines()) == 1


def test_resume_observes_spec_and_foreign_state_without_adopting(preview):
    run, _ = preview
    rows = target()
    root = json.loads(run(rows).stdout)["root"]["desired"]
    rows["root"] = root
    root["metadata"]["uid"] = "existing-root"
    after_create = json.loads(run(rows).stdout)
    assert after_create["root"]["observation"] == "desired-fields-match"
    assert after_create["children"][0]["observation"] == "absent"
    root["spec"]["project"] = "foreign"
    assert json.loads(run(rows).stdout)["root"]["observation"] == "differs"
    rows["service"] = "denied"
    refused = run(rows)
    assert refused.returncode == 1 and not refused.stdout


def test_interrupted_sync_keeps_every_observation_visible(preview):
    run, _ = preview
    rows = target()
    root = json.loads(run(rows).stdout)["root"]["desired"]
    rows["root"] = {**root, "operation": {"sync": {}}}
    rows["work"] = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": "work", "uid": "created-before-interruption"},
    }
    obs = json.loads(run(rows).stdout)
    assert obs["root"]["observation"] == "differs"
    by_name = {r["name"]: r["observation"] for r in obs["children"]}
    assert by_name == {"service": "absent", "work": "desired-fields-match"}
    rows["perfeng-checkout-439"] = {
        "kind": "AppProject",
        "metadata": {"name": "perfeng-checkout-439", "namespace": "argocd"},
    }
    refused = run(rows)
    assert refused.returncode == 1 and not refused.stdout


def test_real_candidate_is_verified_before_private_only_artifact_upload():
    import yaml

    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/handoff.yml"
    steps = yaml.safe_load(workflow.read_text())["jobs"]["publish"]["steps"]
    (upload,) = [
        step for step in steps if "publication/" in step.get("with", {}).get("path", "")
    ]
    assert upload["if"] == "github.event.repository.private"
    assert any(
        "handoff verify" in step.get("run", "") for step in steps[: steps.index(upload)]
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"schemaVersion": True},
        {"kubeSystemUid": ""},
        {"kubeconfig": "relative-to-working-directory"},
    ],
)
def test_unbound_registration_stops_before_api(preview, tmp_path, changes):
    run, calls = preview
    registration = tmp_path / "registration.json"
    registration.write_text(
        json.dumps({**json.loads(registration.read_text()), **changes})
    )
    result = run(target())
    assert result.returncode == 1 and not result.stdout
    assert not calls.exists()


def test_ambiguous_live_identity_never_becomes_absence(preview):
    run, _ = preview
    rows = target()
    rows["work"] = {"kind": "Namespace", "metadata": {"name": "other"}}
    result = run(rows)
    assert result.returncode == 1 and not result.stdout
    assert b"unexpected identity observing Namespace/work" in result.stderr


def test_create_requires_distinct_authorization_and_writer_credential(tmp_path, capsys):
    from handoff.cli import main

    with pytest.raises(SystemExit) as help_result:
        main(["create-root", "--help"])
    assert help_result.value.code == 0
    assert "--authorization" in capsys.readouterr().out
    assert main(["create-root", str(tmp_path), "sha256:" + "a" * 64]) == 1
    assert "invalid command arguments" in capsys.readouterr().err
