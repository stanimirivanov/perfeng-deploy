"""Exercise graph and renderer policy without tools, network or Git clones."""

import json
import pytest
from handoff import Refused
from handoff.rendering import graph, OfflineRenderer


class Source:
    def __init__(self, content):
        self.content = content

    def extract(self, source, directory):
        for path, data in self.content.items():
            (directory / path).parent.mkdir(parents=True, exist_ok=True)
            (directory / path).write_text(data)


class Runner:
    def __init__(self):
        self.commands = []

    def run(self, args, *, cwd=None, input_text=None):
        self.commands.append((args, input_text))
        return (
            "kind: ConfigMap\\napiVersion: v1\\nmetadata: {name: rendered}\\n".replace(
                "\\n", "\n"
            )
        )


TARGET = {"kubeVersion": "1.35.0", "apiVersions": ["example.io/v1/Widget"]}


def test_helm_receives_selected_capabilities_values_and_parameters(tmp_path):
    runner = Runner()
    render = OfflineRenderer(Source({"Chart.yaml": "name: fixture"}), runner, tmp_path)
    spec = {
        "helm": {
            "parameters": [{"name": "tag", "value": "1", "forceString": True}],
            "valuesObject": {"tag": "v"},
            "valueFiles": ["values.yaml"],
        }
    }
    assert render(spec, "target", "app", TARGET)[0]["metadata"]["name"] == "rendered"
    ((args, values),) = runner.commands
    assert args[args.index("--api-versions") + 1] == "example.io/v1/Widget"
    assert args[args.index("--set-string") + 1] == "tag=1"
    assert json.loads(values) == {"tag": "v"}


@pytest.mark.parametrize(
    "files,options",
    [
        ({"Chart.yaml": "chart"}, {"helm": {"parameters": [{"name": "tag"}]}}),
        ({}, {}),
        ({"Chart.yaml": "chart"}, {"kustomize": {}}),
        ({"kustomization.yaml": "{}"}, {"helm": {}}),
        ({"kustomization.yaml": ""}, {}),
        (
            {
                "kustomization.yaml": "resources: [sub]",
                "sub/kustomization.yaml": "resources: [missing]",
            },
            {},
        ),
        ({"kustomization.yaml": "resources: ['https://other.invalid']"}, {}),
        ({"kustomization.yaml": "images: []"}, {"kustomize": {"images": []}}),
        ({"kustomization.yaml": "resources: [../escape]"}, {}),
        ({"kustomization.yaml": "resources: [.]"}, {}),
        ({"kustomization.yaml": "patches: [{path: missing}]"}, {}),
        (
            {
                "kustomization.yaml": "secretGenerator: [{name: x, files: [key=missing]}]"
            },
            {},
        ),
        (
            {"kustomization.yaml": "configMapGenerator: [{name: x, envs: [missing]}]"},
            {},
        ),
    ],
)
def test_unrenderable_source_is_refused_before_execution(tmp_path, files, options):
    runner = Runner()
    with pytest.raises(Refused):
        OfflineRenderer(Source(files), runner, tmp_path)(
            options, "target", "app", TARGET
        )
    assert not runner.commands


def test_application_graph_uses_last_source_and_rejects_cycles():
    root = {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {"name": "root"},
        "spec": {
            "sources": [{"targetRevision": "one"}, {"targetRevision": "two"}],
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": "work",
            },
        },
    }
    selection = {"root": root, "target": TARGET, "foundationApplications": []}

    def render(source, namespace, name, target):
        return [
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "config"},
                "data": {"revision": source["targetRevision"]},
            }
        ]

    records, apps = graph(selection, render)
    assert [app["revision"] for app in apps] == ["one", "two"]
    (record,) = records
    assert record.revision == record.manifest["data"]["revision"] == "two"
    with pytest.raises(Refused):
        graph(selection, lambda *args: [root])


@pytest.mark.parametrize(
    "spec",
    [
        {},
        {"destination": {"server": "other", "namespace": "ns"}},
        {"source": {}, "sources": []},
        {"sources": []},
        {"syncPolicy": {"automated": {}}},
    ],
)
def test_unrenderable_application_is_refused(spec):
    full = {
        "destination": {"server": "https://kubernetes.default.svc", "namespace": "ns"},
        **spec,
    }
    root = {"metadata": {"name": "root"}, "spec": full}
    with pytest.raises(Refused):
        graph(
            {"root": root, "target": TARGET, "foundationApplications": []},
            lambda *args: pytest.fail("unexpected render"),
        )


@pytest.mark.parametrize(
    "rendered", [{}, {"apiVersion": "v1", "kind": "Pod", "metadata": []}, None]
)
def test_invalid_rendered_manifest_identifies_its_application(rendered):
    root = {
        "metadata": {"name": "root"},
        "spec": {
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": "ns",
            },
            "source": {"path": "pkg", "targetRevision": "rev"},
        },
    }
    with pytest.raises(Refused) as refused:
        graph(
            {"root": root, "target": TARGET, "foundationApplications": []},
            lambda *args: [rendered],
        )
    assert refused.value.location == "Application root revision rev source pkg"


@pytest.mark.parametrize(
    "files,options",
    [
        ({"kustomization.yaml": "[]"}, {}),
        ({"Chart.yaml": "chart"}, {"helm": {"values": []}}),
        ({"kustomization.yaml": "resources: []"}, {"unknown": "value"}),
    ],
)
def test_malformed_render_options_fail_before_process(tmp_path, files, options):
    runner = Runner()
    with pytest.raises(Refused):
        OfflineRenderer(Source(files), runner, tmp_path)(options, "ns", "app", TARGET)
    assert not runner.commands


def test_local_kustomize_override_is_checked_before_render(tmp_path):
    runner = Runner()
    source = Source({"kustomization.yaml": "resources: []"})
    docs = OfflineRenderer(source, runner, tmp_path)(
        {"kustomize": {"namespace": "other"}}, "ns", "app", TARGET
    )
    assert docs[0]["kind"] == "ConfigMap"
    assert runner.commands[0][0][:2] == ["kubectl", "kustomize"]


@pytest.mark.integration
@pytest.mark.mutation
def test_real_helm_capability_controls_selected_manifest(tmp_path):
    import os
    import subprocess

    class Helm:
        def run(self, args, *, cwd=None, input_text=None):
            return subprocess.run(
                args,
                cwd=cwd,
                input=input_text,
                text=True,
                capture_output=True,
                check=True,
                timeout=10,
                env={"PATH": os.environ["PATH"]},
            ).stdout

    chart = Source(
        {
            "Chart.yaml": "apiVersion: v2\nname: qualification\nversion: 0.1.0\n",
            "templates/when-present.yaml": '{{ if .Capabilities.APIVersions.Has "example.io/v1/Widget" }}\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: qualified}\n{{ end }}\n',
        }
    )
    render = OfflineRenderer(chart, Helm(), tmp_path)
    assert render({}, "ns", "app", {"kubeVersion": "1.35.0"}) == []
    (result,) = render({}, "ns", "app", TARGET)
    assert result["metadata"]["name"] == "qualified"
