"""Exercise graph and renderer policy without tools, network or Git clones."""

import json
import pytest
from handoff import Refused
from handoff.rendering import OfflineRenderer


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


@pytest.mark.parametrize(
    "values,expected_stdin",
    [
        ({}, None),
        ({"values": "replicas: 2"}, "replicas: 2"),
        ({"valuesObject": {"replicas": 3}, "values": "replicas: 2"}, '{"replicas": 3}'),
    ],
)
def test_helm_invocation_reproduces_argo_inputs(tmp_path, values, expected_stdin):
    from pathlib import Path

    runner = Runner()
    render = OfflineRenderer(
        Source({"Chart.yaml": "name: example", "overrides/v.yaml": "replicas: 1"}),
        runner,
        tmp_path,
    )
    source = {
        "helm": {
            "releaseName": "custom",
            "parameters": [
                {"name": "replicas", "value": "3"},
                {"name": "flag", "value": "true", "forceString": True},
            ],
            "valueFiles": ["overrides/v.yaml"],
            **values,
        }
    }
    render(source, "target-ns", "app", TARGET)
    ((args, stdin),) = runner.commands
    chart = Path(args[3])
    assert chart.parent == tmp_path
    assert args == [
        "helm",
        "template",
        "custom",
        str(chart),
        "--namespace",
        "target-ns",
        "--kube-version",
        "1.35.0",
        "--include-crds",
        "--api-versions",
        "example.io/v1/Widget",
        "-f",
        str(chart / "overrides/v.yaml"),
        *(["-f", "-"] if values else []),
        "--set",
        "replicas=3",
        "--set-string",
        "flag=true",
    ]
    assert stdin == expected_stdin


@pytest.mark.parametrize(
    "options,reason",
    [
        (
            {"typo": 1},
            "unsupported Application source options; review its render semantics",
        ),
        ({"kustomize": {}}, "ambiguous chart and Kustomize options"),
        (
            {"helm": {"unknown": True}},
            "unsupported Helm options; review its render semantics",
        ),
        ({"helm": {"valueFiles": [1]}}, "expected names for Helm values files"),
        (
            {"helm": {"valueFiles": ["/outside"]}},
            "source path must be relative to the selected Git tree",
        ),
        ({"helm": {"parameters": [1]}}, "expected objects for Helm parameters"),
        (
            {"helm": {"parameters": [{"unknown": 1}]}},
            "unsupported Helm parameter; review its render semantics",
        ),
        (
            {"helm": {"parameters": [{"value": "1"}]}},
            "expected a value for Helm parameter name",
        ),
        (
            {"helm": {"parameters": [{"value": 2}]}},
            "invalid Helm parameter value or forceString",
        ),
        (
            {"helm": {"parameters": [{"value": "2", "forceString": 1}]}},
            "invalid Helm parameter value or forceString",
        ),
        ({"helm": {"values": []}}, "invalid Helm values"),
    ],
)
def test_helm_refusal_identifies_the_invalid_option(tmp_path, options, reason):
    runner = Runner()
    with pytest.raises(Refused) as refused:
        OfflineRenderer(Source({"Chart.yaml": "{}"}), runner, tmp_path)(
            options, "ns", "app", TARGET
        )
    assert str(refused.value) == reason
    assert runner.commands == []


@pytest.mark.parametrize(
    "contents,options,reason",
    [
        (
            {},
            {},
            "unsupported source layout; provide a reviewed Kustomize or Helm render",
        ),
        (
            {"kustomization.yaml": ""},
            {},
            "empty kustomization.yaml; supply a Kustomization object",
        ),
        ({"kustomization.yaml": "[]"}, {}, "invalid Kustomization"),
        (
            {"kustomization.yaml": "{}"},
            {"helm": {}},
            "selected chart has no Chart.yaml",
        ),
        (
            {"kustomization.yaml": "{}"},
            {"kustomize": {"typo": True}},
            "unsupported Kustomize options; review its render semantics",
        ),
        pytest.param(
            {
                "kustomization.yaml": "resources: [nested]",
                "nested/kustomization.yaml": (
                    "resources: [cm.yaml]\nlabels: [{pairs: {qualification: synthetic}}]"
                ),
                "nested/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cm}",
            },
            {},
            "unsupported Kustomize source fields; review its render semantics",
            id="nested-labels",
        ),
        pytest.param(
            {
                "kustomization.yaml": "resources: [nested]",
                "nested/kustomization.yaml": "resources: [../sibling]",
                "sibling/kustomization.yaml": "resources: [cm.yaml]",
                "sibling/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cm}",
            },
            {},
            "source path must be relative to the selected Git tree",
            id="sibling-directory",
        ),
        (
            {"kustomization.yaml": "typo: false"},
            {},
            "unsupported Kustomize source fields; review its render semantics",
        ),
        (
            {"kustomization.yaml": "resources: [.]"},
            {},
            "source path must be relative to the selected Git tree",
        ),
        (
            {"kustomization.yaml": "resources: [1]"},
            {},
            "expected names for Kustomize resources",
        ),
        *(
            (
                {"kustomization.yaml": f"resources: [{json.dumps(value)}]"},
                {},
                "select a pinned local Kustomize input",
            )
            for value in ["dir:x", "a//b", "q?x"]
        ),
        (
            {"kustomization.yaml": "resources: [missing]"},
            {},
            "missing local Kustomize input; check the pinned source",
        ),
        (
            {"kustomization.yaml": "patches: [{}]"},
            {"kustomize": {"patches": [1]}},
            "expected objects for patch overrides",
        ),
        (
            {"kustomization.yaml": "patches: [1]"},
            {},
            "expected objects for Kustomize patches",
        ),
        (
            {"kustomization.yaml": "patches: [{path: 5}]"},
            {},
            "select a pinned local Kustomize input",
        ),
        *(
            ({"kustomization.yaml": f"{key}: [1]"}, {}, f"expected objects for {key}")
            for key in ["secretGenerator", "configMapGenerator"]
        ),
        *(
            (
                {"kustomization.yaml": f"configMapGenerator: [{{{field}: [1]}}]"},
                {},
                f"expected names for generator {label}",
            )
            for field, label in [("envs", "envs"), ("files", "files")]
        ),
        *(
            (
                {"kustomization.yaml": f"{field}: []"},
                {"kustomize": {field: []}},
                f"ambiguous {field} override; verify Argo merge semantics",
            )
            for field in ["images", "replicas", "namePrefix", "nameSuffix"]
        ),
    ],
)
def test_kustomize_refusal_identifies_first_invalid_input(
    tmp_path, contents, options, reason
):
    runner = Runner()
    with pytest.raises(Refused) as refused:
        OfflineRenderer(Source(contents), runner, tmp_path)(
            options, "ns", "app", TARGET
        )
    assert str(refused.value) == reason
    assert runner.commands == []


def test_kustomize_renders_merged_and_revalidated_local_inputs(tmp_path):
    import yaml
    from pathlib import Path

    original = {
        "apiVersion": "kustomize.config.k8s.io/v1beta1",
        "kind": "Kustomization",
        "generatorOptions": {"disableNameSuffixHash": True},
        "namespace": "before",
        "resources": ["base"],
        "patches": [{"path": "patch.yaml"}],
        "secretGenerator": [{"name": "cert", "files": ["tls.crt=cert.pem"]}],
        "configMapGenerator": [{"name": "settings", "envs": ["app.env"]}],
    }
    options = dict(
        namespace="after",
        namePrefix="p-",
        nameSuffix="-s",
        patches=[{"path": "second.yaml"}],
        images=[],
        replicas=[],
    )

    class Kubectl:
        def run(self, args, *, cwd=None, input_text=None):
            directory = Path(args[-1])
            assert directory.parent == tmp_path
            assert args == ["kubectl", "kustomize", str(directory)]
            effective = yaml.safe_load((directory / "kustomization.yaml").read_text())
            assert effective == {
                **original,
                **options,
                "patches": original["patches"] + options["patches"],
            }
            return "---\nkind: ConfigMap\n---\n---\nkind: Pod\n"

    files = {path: "" for path in ["patch.yaml", "second.yaml", "app.env", "cert.pem"]}
    files.update(
        {
            "kustomization.yaml": yaml.safe_dump(original),
            "base/kustomization.yaml": "resources: []",
        }
    )
    assert OfflineRenderer(Source(files), Kubectl(), tmp_path)(
        {"kustomize": options}, "ns", "app", TARGET
    ) == [
        {"kind": "ConfigMap"},
        {"kind": "Pod"},
    ]


def test_helm_refuses_parent_relative_values_before_invoking_tool(tmp_path):
    runner = Runner()
    render = OfflineRenderer(Source({"Chart.yaml": "name: example"}), runner, tmp_path)
    with pytest.raises(Refused, match="relative to the selected Git tree"):
        render({"helm": {"valueFiles": ["../values.yaml"]}}, "target", "app", TARGET)
    assert runner.commands == []
