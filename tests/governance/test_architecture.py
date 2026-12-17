"""Check the change in test architecture without a historical allowlist."""

import ast
from collections import Counter
import os
from pathlib import Path
import subprocess
import warnings

import pytest

ROOT = Path(__file__).resolve().parents[2]


def git(repo, *args):
    return subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, check=True, text=True, timeout=15
    ).stdout


def commit(repo, path, source):
    file = repo / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(source)
    git(repo, "add", path)
    git(
        repo,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.org",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "Fixture",
    )
    return git(repo, "rev-parse", "HEAD").strip()


@pytest.fixture
def diverged(tmp_path):
    git(tmp_path, "init", "-q")
    path = "tests/test_existing.py"
    commit(tmp_path, "tests/runs/test_other.py", "example = 1")
    fork = commit(tmp_path, path, "from test_old import example\n")
    base = commit(tmp_path, path, "from test_new import example\n")
    git(tmp_path, "update-ref", "refs/remotes/origin/main", base)
    git(tmp_path, "switch", "-q", "--detach", fork)
    return tmp_path, path, base


def is_test(name):
    return name.startswith("test_") or name.endswith("_test")


def imported_tests(tree, modules):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if any(map(is_test, alias.name.split("."))):
                    yield alias.name
        if isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            for alias in node.names:
                if any(map(is_test, module.split("."))) or alias.name in modules:
                    yield f"{module} import {alias.name}"


def command_calls(tree):
    for statement in tree.body:
        if isinstance(statement, ast.If) and ast.unparse(statement.test) in {
            "__name__ == '__main__'",
            "'__main__' == __name__",
        }:
            for node in ast.walk(statement):
                if isinstance(node, ast.Call) and ast.unparse(node.func) not in {
                    "pytest.main",
                    "unittest.main",
                    "sys.exit",
                    "SystemExit",
                }:
                    yield ast.unparse(node.func)
        if isinstance(statement, (ast.Expr, ast.Assign, ast.AnnAssign)):
            for node in ast.walk(statement):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"parse_args", "parse_known_args"}
                ):
                    yield node.func.attr


def findings(source, modules):
    tree = ast.parse(source)
    for dependency in imported_tests(tree, modules):
        yield f"import {dependency} — extract shared support from the test module"
    for command in command_calls(tree):
        yield f"command {command} — move maintained executable behavior to src/"


def violations(repo, base="origin/main", head="HEAD"):
    common = git(repo, "merge-base", base, head).strip()
    changes = git(
        repo,
        "diff",
        "--no-renames",
        "--diff-filter=AMT",
        "--name-status",
        "-z",
        common,
        head,
        "--",
        "tests/*.py",
    ).split("\0")
    modules = {
        Path(p).stem
        for p in git(repo, "ls-tree", "-r", "--name-only", "-z", head, "tests").split(
            "\0"
        )
        if p.endswith(".py") and is_test(Path(p).stem)
    }
    errors = []
    fields = iter(changes[:-1])
    for status, path in zip(fields, fields, strict=True):
        before = "" if status == "A" else git(repo, "show", f"{common}:{path}")
        after = git(repo, "show", f"{head}:{path}")
        file = Path(path)
        if status == "A" and file.parent == Path("tests") and is_test(file.stem):
            errors.append(f"{path}: place new tests under a capability directory")
        if status == "A" and file.name == "__main__.py":
            errors.append(f"{path}: move the package command to src/")
        introduced = Counter(findings(after, modules)) - Counter(
            findings(before, modules)
        )
        errors.extend(f"{path}: {msg}" for msg in introduced)
        if (lines := len(after.splitlines())) > 400:
            warnings.warn(f"{path}: {lines} lines — review cohesion", stacklevel=2)
    return errors


def check_architecture(repo):
    errors = violations(
        repo,
        os.environ.get("TEST_ARCHITECTURE_BASE", "origin/main"),
        os.environ.get("TEST_ARCHITECTURE_HEAD", "HEAD"),
    )
    assert not errors, "\n".join(errors)


def test_incremental_architecture():
    check_architecture(ROOT)


def test_workflow_uses_event_pair(diverged, monkeypatch):
    repo, path, base = diverged
    head = commit(repo, path, "import test_other")
    commit(repo, path, "import support")
    monkeypatch.setenv("TEST_ARCHITECTURE_BASE", base)
    monkeypatch.setenv("TEST_ARCHITECTURE_HEAD", head)
    with pytest.raises(AssertionError, match="test_existing.py: import test_other"):
        check_architecture(repo)
    monkeypatch.delenv("TEST_ARCHITECTURE_BASE")
    monkeypatch.delenv("TEST_ARCHITECTURE_HEAD")
    check_architecture(repo)


def test_local_comparison_uses_merge_base(diverged):
    repo, path, _ = diverged
    commit(repo, path, "# unrelated edit\nfrom test_old import example\n")
    assert not violations(repo)
    commit(repo, path, "from support import example\n")
    assert not violations(repo)
    commit(repo, path, "from test_new import example\n")
    assert any(path in msg and "test_new" in msg for msg in violations(repo))


def test_duplicate_import_cannot_hide_behind_existing_edge(diverged):
    repo, path, _ = diverged
    commit(
        repo,
        path,
        "from test_old import example\nfrom test_old import example as another",
    )
    assert len(violations(repo)) == 1


@pytest.mark.parametrize(
    "statement",
    [
        "import support, test_other as other",
        "from test_other import thing as renamed",
        "from .. import test_other as helper",
        "from .test_other import thing",
        "import tests.runs.test_other",
        "from tests.runs import test_other",
        "from runs.other_test import example",
    ],
)
def test_ci_checks_exact_head_without_count_allowance(diverged, statement):
    repo, path, base = diverged
    head = commit(repo, path, statement)
    commit(repo, path, "from support import example")
    assert any("import" in msg and path in msg for msg in violations(repo, base, head))


@pytest.mark.parametrize("filename", ["test_new.py", "new_test.py"])
def test_new_root_tests_need_a_domain(diverged, filename):
    repo, _, _ = diverged
    commit(repo, "tests/" + filename, "def test_something(): pass")
    assert any("capability" in msg and filename in msg for msg in violations(repo))


@pytest.mark.parametrize(
    "filename,source",
    [
        ("command.py", "if __name__ == '__main__': main()"),
        ("command.py", "if '__main__' == __name__: raise SystemExit(run())"),
        ("__main__.py", "from commands import run\nrun()"),
        (
            "command.py",
            "import argparse\nargs = argparse.ArgumentParser().parse_args()",
        ),
    ],
)
def test_command_belongs_in_source(diverged, filename, source):
    repo, _, _ = diverged
    commit(repo, "tests/runs/" + filename, source)
    assert any("src/" in msg and filename in msg for msg in violations(repo))


def test_normal_test_execution_and_fixtures_are_allowed(diverged):
    repo, _, _ = diverged
    commit(repo, "tests/runs/support.py", "def test_data(): return 42")
    commit(
        repo,
        "tests/runs/test_run.py",
        """
from .support import test_data
import unittest
program = "if __name__ == '__main__': main()"
def test_program():
    assert test_data() == 42
if __name__ == '__main__':
    unittest.main()
""",
    )
    assert not violations(repo)


def test_cohesion_is_advisory(diverged):
    repo, _, _ = diverged
    commit(repo, "tests/runs/test_large.py", "# line\n" * 401)
    with pytest.warns(UserWarning, match="test_large.py.*401.*cohesion"):
        assert not violations(repo)
