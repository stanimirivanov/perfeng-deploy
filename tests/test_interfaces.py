"""Guard the supported handoff imports and the size of each interface."""

import ast
import importlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_public_interfaces():
    for path in (ROOT / "src/handoff").rglob("__init__.py"):
        parts = path.parent.relative_to(ROOT / "src").parts
        if any(part.startswith("_") for part in parts):
            continue
        module = importlib.import_module(".".join(parts))
        assert len(module.__all__) <= 5, module
        assert all(getattr(module, name).__doc__ for name in module.__all__), module


def test_tests_use_public_interfaces():
    for path in (ROOT / "tests").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if (
                isinstance(node, ast.ImportFrom)
                and (node.module or "").split(".")[0] == "handoff"
            ):
                assert all(
                    not part.startswith("_") for part in node.module.split(".")
                ), path
                exported = importlib.import_module(node.module).__all__
                assert all(alias.name in exported for alias in node.names), (
                    path,
                    node.lineno,
                )
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = alias.name.split(".")
                    if parts[0] == "handoff":
                        assert all(not part.startswith("_") for part in parts), path
            if (
                isinstance(node, ast.Call)
                and node.args
                and isinstance(node.args[0], ast.Constant)
            ):
                target = node.args[0].value
                if getattr(node.func, "id", None) == "patch":
                    assert not (
                        isinstance(target, str) and target.startswith("handoff.")
                    ), path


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
