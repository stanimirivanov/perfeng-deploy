"""Guard supported Handoff and Qualification imports and interface size."""

import ast
import importlib
from itertools import chain
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = {"handoff", "qualification"}


def test_public_interfaces():
    paths = chain.from_iterable(
        (ROOT / "src" / package).rglob("__init__.py") for package in PACKAGES
    )
    for path in paths:
        parts = path.parent.relative_to(ROOT / "src").parts
        if any(part.startswith("_") for part in parts):
            continue
        module = importlib.import_module(".".join(parts))
        assert len(module.__all__) <= 5, module
        if len(parts) > 1:
            definitions = [
                node
                for source in path.parent.glob("*.py")
                for node in ast.walk(ast.parse(source.read_text()))
                if isinstance(node, (ast.ClassDef, ast.FunctionDef))
            ]
            assert len(module.__all__) * 5 <= len(definitions), module
        assert all(getattr(module, name).__doc__ for name in module.__all__), module


def test_tests_and_candidate_use_public_interfaces():
    paths = chain(
        (ROOT / "tests").rglob("*.py"),
        (ROOT / "src/qualification").rglob("*.py"),
        [ROOT / "qualification/candidate.py"],
    )
    for path in paths:
        tree = ast.parse(path.read_text())
        aliases = {}
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.level == 0
                and (node.module or "").split(".")[0] in PACKAGES
            ):
                module = node.module
                assert all(not part.startswith("_") for part in module.split(".")), path
                exported = importlib.import_module(module).__all__
                for alias in node.names:
                    assert alias.name in exported, (path, node.lineno)
                    aliases[alias.asname or alias.name] = module + "." + alias.name
            if isinstance(node, ast.Import):
                for alias in node.names:
                    package = alias.name.split(".")[0]
                    if package in PACKAGES:
                        assert all(
                            not part.startswith("_") for part in alias.name.split(".")
                        ), path
                        assert hasattr(
                            importlib.import_module(alias.name), "__all__"
                        ), path
                        aliases[alias.asname or package] = (
                            alias.name if alias.asname else package
                        )
        audit_access(tree, aliases, path)


def audit_access(tree, aliases, path):
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            module = aliases.get(node.value.id)
            if module and module in sys.modules:
                assert node.attr in sys.modules[module].__all__, (
                    path,
                    node.lineno,
                    node.attr,
                )
        if isinstance(node, ast.Call) and node.args:
            target = node.args[0]
            is_patch = ast.unparse(node.func).split(".")[-1] in {
                "patch",
                "object",
                "setattr",
            }
            if (
                is_patch
                and isinstance(target, ast.Constant)
                and isinstance(target.value, str)
            ):
                assert target.value.split(".")[0] not in PACKAGES, (path, node.lineno)
            if is_patch and isinstance(target, ast.Name):
                assert target.id not in aliases, (path, node.lineno)


def test_refusal_catalog_matches_public_errors():
    from handoff.errors import catalog

    expected = [
        "# Handoff refusal catalog",
        "",
        "| Code | Operator action |",
        "| --- | --- |",
    ]
    expected.extend(f"| `{code}` | {action} |" for code, action in catalog().items())
    assert (ROOT / "docs/handoff-refusals.md").read_text() == "\n".join(expected) + "\n"


def test_architecture_diagram_tracks_direct_domain_imports():
    import grimp

    graph = grimp.build_graph("handoff", cache_dir=None)
    domains = {
        "cli",
        "_publish",
        "rendering",
        "release",
        "inventory",
        "registry",
        "acquire",
        "oci_release",
        "delivery",
        "trust",
    }
    edges = set()
    for module in graph.modules:
        parts = module.split(".")
        if len(parts) < 2 or parts[1] not in domains:
            continue
        for dependency in graph.find_modules_directly_imported_by(module):
            dest = dependency.split(".")
            if len(dest) > 1 and dest[1] in domains and dest[1] != parts[1]:
                edges.add((parts[1].strip("_"), dest[1].strip("_")))
    diagram = "\n".join(f"    {a} --> {b}" for a, b in sorted(edges))
    assert (
        f"```mermaid\nflowchart TD\n{diagram}\n```"
        in (ROOT / "docs/handoff-architecture.md").read_text()
    )


def test_architecture_local_links_resolve():
    import re

    doc = ROOT / "docs/handoff-architecture.md"
    for target in re.findall(r"\]\(([^)]+)\)", doc.read_text()):
        if "://" not in target:
            assert (doc.parent / target.split("#")[0]).is_file(), target
