"""Run the maintained review command on isolated Git histories."""

import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import pytest
from qualification.review import main

TABLE = Path("docs/deployment-mechanisms.csv")
ROOT = Path(__file__).resolve().parents[2]
FIELDS = (ROOT / TABLE).read_text().splitlines()[0].split(",")


class TestReviewCommand(unittest.TestCase):
    def test_review_artifact_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            base, _ = declaration_test_repo(repo)
            body = repo / "body"
            body.write_text("Mechanisms: changed")
            report = repo / "report"
            command = [
                sys.executable,
                "-m",
                "qualification.review",
                "--pr-body",
                str(body),
                "--base",
                base,
            ]
            subprocess.run(
                [*command, "--report", str(report)],
                check=True,
                cwd=repo,
                capture_output=True,
                timeout=10,
            )
            verify = [*command, "--check-report", str(report)]
            subprocess.run(
                verify, check=True, cwd=repo, capture_output=True, timeout=10
            )
            report.write_text("stale")
            result = subprocess.run(verify, cwd=repo, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"stale review report", result.stderr)

    def test_expired_release_scope_command(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            declaration_test_repo(repo)
            rows = {
                r["id"]: r
                for r in csv.DictReader((repo / TABLE).read_text().splitlines())
            }
            rows["changed"].update(
                {
                    "class": "custom",
                    "owner_acceptance": "https://example.org/decision",
                    "review_by": "2000-01-01",
                }
            )
            commit_inventory(repo, repo / TABLE, rows.values())
            command = [sys.executable, "-m", "qualification.review", "--release-scope"]
            blocked = subprocess.run(
                [*command, "unchanged,changed"],
                cwd=repo,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(blocked.returncode, 1)
            self.assertIn(b"expired release exceptions: changed", blocked.stderr)
            subprocess.run(
                [*command, "unchanged"],
                check=True,
                cwd=repo,
                capture_output=True,
                timeout=10,
            )

    def test_declaration_command(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            base, head = declaration_test_repo(repo)
            path = repo / "input"
            for option, content, status, diagnostic in (
                ("--pr-body", "Mechanisms: changed", 0, "passed"),
                (
                    "--pr-body",
                    "Mechanisms: none — documentation",
                    1,
                    "changed inventory rows: changed",
                ),
                (
                    "--pr-body",
                    "Mechanisms: unchanged",
                    1,
                    "changed inventory rows: changed",
                ),
                ("--pr-body", "", 1, "exactly one Mechanisms:"),
                ("--pr-body", "Mechanisms: changed, unknown", 1, "inventory IDs"),
                ("--event", pr_event(base, head, 7), 1, "must be text"),
                ("--event", '{"pull_request":{}}', 1, "base and head SHAs"),
                ("--event", "{}", 1, "pull_request.body"),
                ("--event", "not JSON", 1, "invalid JSON"),
                ("--event", pr_event(base, head, "Mechanisms: changed"), 0, "passed"),
                (
                    "--event",
                    pr_event(base, head, "Mechanisms: unchanged"),
                    1,
                    "changed inventory rows: changed",
                ),
                (
                    "--event",
                    pr_event(base, base, "Mechanisms: changed"),
                    1,
                    "checked-out PR head",
                ),
            ):
                with self.subTest(option=option, content=content):
                    path.write_text(content)
                    args = ["--base", base] if option == "--pr-body" else []
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-m",
                            "qualification.review",
                            option,
                            str(path),
                            *args,
                        ],
                        cwd=repo,
                        capture_output=True,
                        text=True,
                        env={
                            **os.environ,
                            "GITHUB_STEP_SUMMARY": str(repo / "summary"),
                        },
                        timeout=10,
                        check=False,
                    )
                    if option == "--event" and status == 0:
                        self.assertIn(
                            "Changed IDs: changed", (repo / "summary").read_text()
                        )
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertIn(diagnostic, result.stdout + result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    if "changed inventory rows" in diagnostic:
                        self.assertIn("Mechanisms: changed", result.stdout)
                        self.assertTrue(
                            result.stdout.startswith("## Mechanism changes")
                        )


def pr_event(base, head, body):
    return json.dumps(
        {"pull_request": {"base": {"sha": base}, "head": {"sha": head}, "body": body}}
    )


def declaration_test_repo(repo):
    table = repo / TABLE
    table.parent.mkdir()
    git("init", "-q", cwd=repo)
    unchanged = dict.fromkeys(FIELDS, "example")
    unchanged.update(
        id="unchanged",
        scope="shipped",
        disposition="accept",
        owner_acceptance="",
        review_by="",
    )
    unchanged["class"] = "standard"
    changed = {**unchanged, "id": "changed"}
    base = commit_inventory(repo, table, [unchanged, changed])
    head = commit_inventory(
        repo, table, [unchanged, {**changed, "rationale": "Revised rationale"}]
    )
    return base, head


def commit_inventory(repo, table, rows):
    with table.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    git("add", str(TABLE), cwd=repo)
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.org",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "Fixture inventory",
        cwd=repo,
    )
    return git("rev-parse", "HEAD", cwd=repo).strip()


def git(*args, cwd=ROOT):
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, timeout=30, check=True
    ).stdout


@pytest.mark.parametrize(
    "args", [["--pr-body", "body"], ["--release-scope", "a", "--report", "output"]]
)
def test_reject_incompatible_arguments(args):
    with pytest.raises(SystemExit) as exc:
        main(args)
    assert exc.value.code == 2


@pytest.mark.integration
@pytest.mark.parametrize(
    "fixture,reason",
    [
        pytest.param(
            ("e3", "_writer.py", "checkout-workload-sync-dispatch"),
            "offline implementation",
            id="e3-offline implementation",
        ),
        pytest.param(
            ("review", "_writer.py", "checkout-workload-sync-dispatch"),
            "contributor review tooling",
            id="review-contributor review tooling",
        ),
        pytest.param(
            (
                "fixtures",
                "migration_guard.py",
                "preparation-migration-effect-attribution",
            ),
            "preparation-migration-effect-attribution offline implementation",
            id="migration-admission-replay",
        ),
    ],
)
def test_accidentally_packaged_writer(tmp_path, monkeypatch, capsys, fixture, reason):
    """Build a real wheel with a deliberately included checkout-only module."""
    repo = tmp_path
    _, base = declaration_test_repo(repo)
    package, module, name = fixture
    directory = repo / "src" / "qualification" / package
    directory.mkdir(parents=True)
    (directory / module).write_text("raise RuntimeError")
    (repo / "pyproject.toml").write_text(
        '[build-system]\nrequires=["setuptools>=77"]\nbuild-backend="setuptools.build_meta"\n'
        '[project]\nname="test-review-fixture"\nversion="1"\n'
        '[tool.setuptools.packages.find]\nwhere=["src"]\n'
    )
    git("add", "src", "pyproject.toml", cwd=repo)
    rows = list(csv.DictReader((repo / TABLE).read_text().splitlines()))
    rows.append(
        {
            **rows[0],
            "id": name,
            "scope": "proposal-only",
            "disposition": "pending",
            "class": "custom",
        }
    )
    commit_inventory(repo, repo / TABLE, rows)
    (repo / "body").write_text(f"Mechanisms: {name}")
    monkeypatch.chdir(repo)
    assert main(["--base", base, "--pr-body", "body"]) == 1
    assert reason in capsys.readouterr().err


@pytest.mark.integration
def test_installed_proposal_holds(tmp_path, capsys):
    """A complete run must reach every registered installed refusal."""
    body = tmp_path / "body"
    body.write_text("Mechanisms: none — verify existing proposals")
    assert main(["--base", "HEAD", "--pr-body", str(body)]) == 0
    assert "Installed holds verified:" in capsys.readouterr().out


@pytest.mark.integration
@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ("missing", "not found"),
        ("pytest.skip()", "1 skipped"),
        ("return", "3 passed"),
        ('raise Refused("wrong prerequisite")', "wrong prerequisite"),
        ('return "unexpected-acceptance", selected', "assert 0 == 1"),
        ('(session / "checkpoint").touch()', "unexpected recovery checkpoint"),
    ],
)
def test_invalid_run_evidence(tmp_path, monkeypatch, capfd, fault, reason):
    """Keep package exclusions intact while corrupting the selected installed proof."""
    repo = tmp_path / "fixture"
    git("clone", "--quiet", "--depth=1", ROOT.as_uri(), str(repo))
    table = repo / TABLE
    rows = [
        row
        for row in csv.DictReader(table.read_text().splitlines())
        if row["scope"] != "proposal-only" or row["id"] == "checkout-ci-gateway"
    ]
    inject_fault(repo, fault)
    git("add", "src", "tests", cwd=repo)
    commit_inventory(repo, table, rows)
    (repo / "body").write_text("Mechanisms: none — isolated Run control")
    monkeypatch.chdir(repo)
    assert main(["--base", "HEAD", "--pr-body", "body"]) == 1
    out, err = capfd.readouterr()
    assert "installed boundary check failed for checkout-ci-gateway" in err
    assert "Missing or repeated boundary evidence: tests/runs/test_installed.py" in err
    assert reason in out + err


def inject_fault(repo, fault):
    path = repo / "tests/runs/test_installed.py"
    if fault == "missing":
        anchor = "def test_receipt_handoff("
        replacement = "def omitted("
    elif fault in ("pytest.skip()", "return"):
        anchor = "    began = monotonic()"
        replacement = f"    {fault}\n{anchor}"
    else:
        path = repo / "src/handoff/installer/_run.py"
        anchor = "    access(\n        attempt.receipt.is_file()"
        replacement = f"    if not attempt.receipt.exists():\n        {fault}\n{anchor}"
    source = path.read_text()
    assert source.count(anchor) == 1
    path.write_text(source.replace(anchor, replacement))
