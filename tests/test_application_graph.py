"""Resolve selected Application identities and their ordered delivery gates."""

import pytest
from handoff import Refused
from handoff.errors import Code
from handoff.rendering import graph

TARGET = {"kubeVersion": "1.35.0", "apiVersions": ["example.io/v1/Widget"]}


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


def selected_app(name="root", **spec):
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {"name": name},
        "spec": {
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": "work",
            },
            **spec,
        },
    }


@pytest.mark.parametrize(
    "root,reason",
    [
        ({}, "invalid Application identity or spec"),
        ({"metadata": {"name": 1}, "spec": {}}, "invalid Application identity or spec"),
        (
            {"metadata": {"name": "root"}, "spec": []},
            "invalid Application identity or spec",
        ),
        (
            selected_app(destination=None),
            "Application root has an unresolved target destination",
        ),
        (
            selected_app(destination={"server": "https://kubernetes.default.svc"}),
            "Application root has an unresolved target destination",
        ),
        (
            selected_app(destination={"server": "foreign", "namespace": "work"}),
            "Application root has an unresolved target destination",
        ),
        (
            selected_app(syncPolicy=[]),
            "selected Application must use manual sync at its delivery gate",
        ),
        *(
            (
                selected_app(syncPolicy={"automated": {"enabled": value}}),
                "selected Application must use manual sync at its delivery gate",
            )
            for value in (0, 0.0)
        ),
        (
            selected_app(source={}, sources=[]),
            "Application root has ambiguous source selection",
        ),
        *(
            (selected_app(sources=value), "Application root has no selected sources")
            for value in [False, {}, [], [False]]
        ),
    ],
)
def test_root_refusal_is_actionable_before_render(root, reason):
    with pytest.raises(Refused) as refused:
        graph(
            {"root": root, "target": TARGET, "foundationApplications": []},
            lambda *_: pytest.fail("unexpected render"),
        )
    assert str(refused.value) == reason


@pytest.mark.parametrize(
    "target,code,reason",
    [
        (
            {"unknown": True},
            Code.SOURCE,
            "unsupported target settings; review its render semantics",
        ),
        (
            {"kubeVersion": "1.35.0", "unreviewed": True},
            Code.SOURCE,
            "unsupported target settings; review its render semantics",
        ),
        ({}, Code.INPUT, "expected a value for kubeVersion"),
        *(
            ({"kubeVersion": value}, Code.INPUT, "expected a value for kubeVersion")
            for value in (False, 1, 1.0, "")
        ),
        *(
            (
                {"kubeVersion": "1.35.0", "apiVersions": [value]},
                Code.INPUT,
                "expected names for apiVersions",
            )
            for value in (False, 1, 1.0, "")
        ),
    ],
)
def test_graph_rejects_unqualified_capabilities(target, code, reason):
    with pytest.raises(Refused) as refused:
        graph(
            {
                "root": selected_app(source={}),
                "target": target,
                "foundationApplications": [],
            },
            lambda *_: pytest.fail("unexpected render"),
        )
    assert refused.value.code is code
    assert str(refused.value) == reason


@pytest.mark.parametrize(
    "doc",
    [
        {"apiVersion": 1, "kind": "Pod", "metadata": {"name": "item"}},
        {"apiVersion": "v1", "kind": 1, "metadata": {"name": "item"}},
        {"apiVersion": "v1", "kind": "Pod", "metadata": {}},
    ],
)
def test_unknown_source_and_revision_remain_locatable(doc):
    with pytest.raises(Refused) as refused:
        graph(
            {
                "root": selected_app(source={}),
                "target": TARGET,
                "foundationApplications": [],
            },
            lambda *_: [doc],
        )
    assert (
        str(refused.value)
        == "Application root revision unresolved source ?: malformed source or resource"
    )


def test_graph_deduplicates_by_api_group_kind_effective_namespace_and_name():
    def resource(api, kind="Thing", name="item", **metadata):
        return {"apiVersion": api, "kind": kind, "metadata": {"name": name, **metadata}}

    first = [
        resource("example.org/v1"),
        resource("other.org/v1"),
        resource("example.org/v1", namespace="elsewhere"),
        resource("example.org/v1", kind="Other"),
        resource("example.org/v1", name="another"),
    ]
    newer = resource("example.org/v2", namespace="work")
    sources = [
        {"targetRevision": rev, "path": "path/" + rev, "repoURL": "repo/" + rev}
        for rev in ["one", "two"]
    ]
    root = selected_app(sources=sources, syncPolicy={"automated": {"enabled": False}})

    def render(source, dest, name, target):
        assert (dest, name, target) == ("work", "root", TARGET)
        return first if source == sources[0] else [newer]

    records, apps = graph(
        {"root": root, "target": TARGET, "foundationApplications": []}, render
    )
    assert apps == [
        dict(
            name="root",
            revision=rev,
            source="path/" + rev,
            repository="repo/" + rev,
            namespace="work",
            stage="root",
        )
        for rev in ["one", "two"]
    ]
    assert records == [
        ("root", "two", "root", "work", newer),
        *(("root", "one", "root", "work", obj) for obj in first[1:]),
    ]


def test_nested_apps_are_scoped_by_namespace_and_foundation_selection():
    root = selected_app(source={"targetRevision": "rootrev"})
    children = [selected_app("storage", source={}), selected_app("service", source={})]
    selection = {"root": root, "target": TARGET, "foundationApplications": ["storage"]}
    records, apps = graph(
        selection, lambda s, *_: children if s.get("targetRevision") else []
    )
    assert [app["stage"] for app in apps] == ["root", "foundations", "workloads"]
    assert [r.manifest for r in records] == children
    another_root = selected_app(source={})
    another_root["metadata"]["namespace"] = "elsewhere"
    _, apps = graph(
        selection, lambda s, *_: [another_root] if s.get("targetRevision") else []
    )
    assert len(apps) == 2
    another_root["metadata"]["namespace"] = "argocd"
    with pytest.raises(Refused) as refused:
        graph(selection, lambda s, *_: [another_root])
    assert str(refused.value) == "duplicate or cyclic Application root"


@pytest.mark.parametrize("value", [[], {}, 7, None, "", "   "])
@pytest.mark.parametrize("field", ["application", "destination", "manifest"])
def test_invalid_namespace_is_a_located_source_refusal(field, value):
    root = selected_app(source={"targetRevision": "rev", "path": "chart"})
    obj = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg"}}
    if field == "application":
        root["metadata"]["namespace"] = value
    elif field == "destination":
        root["spec"]["destination"]["namespace"] = value
    else:
        obj["metadata"]["namespace"] = value

    def render(*_):
        assert field == "manifest", "invalid Application reached the renderer"
        return [obj]

    with pytest.raises(Refused) as refused:
        graph({"root": root, "target": TARGET, "foundationApplications": []}, render)
    assert refused.value.code is Code.SOURCE
    assert refused.value.location == (
        "Application root revision rev source chart"
        if field == "manifest"
        else "Application root"
    )
    assert "namespace" in str(refused.value)
