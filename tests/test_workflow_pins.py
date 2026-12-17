"""Check GitHub Actions references in the maintained workflows and actions."""

import os
import re
import subprocess
import unittest
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from textwrap import dedent

import yaml


COMMIT_REF = re.compile(r"[^/@\s]+(?:/[^/@\s]+)+@[0-9a-f]{40}", re.IGNORECASE)
IMAGE_REF = re.compile(r"[^/@\s]+(?:/[^/@\s]+)*@sha256:[0-9a-f]{64}")
LOCAL_REF = re.compile(r"(?:\.|\$)/(?!/)[^@\s]*")


def step_references(container, location):
    for index, step in enumerate(container.get("steps", [])):
        if "uses" in step:
            yield f"{location}.steps[{index}].uses", step["uses"]


def workflow_references(workflow):
    for job_id, job in workflow["jobs"].items():
        location = f"jobs.{job_id}"
        if "uses" in job:
            yield f"{location}.uses", job["uses"]
        yield from step_references(job, location)


def action_references(action):
    runs = action["runs"]
    yield from step_references(runs, "runs")
    if runs.get("using") == "docker":
        yield "runs.image", runs["image"]


def is_immutable(location, ref):
    if not isinstance(ref, str):
        return False
    if location == "runs.image":
        path = PurePosixPath(ref)
        if path.name.lower() == "dockerfile" and not path.is_absolute():
            return ".." not in path.parts and not ref.startswith("docker://")
    if location == "runs.image" or ref.startswith("docker://"):
        return bool(IMAGE_REF.fullmatch(ref.removeprefix("docker://")))
    return bool(
        COMMIT_REF.fullmatch(ref)
        or (LOCAL_REF.fullmatch(ref) and ".." not in ref.split("/"))
    )


def pin_violations(repository):
    workflows = [
        path
        for path in (repository / ".github" / "workflows").glob("*")
        if path.suffix in {".yml", ".yaml"}
    ]
    tracked_actions = subprocess.run(
        [
            "git",
            "ls-files",
            "-z",
            "--",
            ":(glob)**/action.yml",
            ":(glob)**/action.yaml",
        ],
        cwd=repository,
        capture_output=True,
        check=True,
        timeout=10,
    )
    actions = {
        repository / os.fsdecode(name)
        for name in tracked_actions.stdout.split(b"\0")
        if name
    }
    for path in sorted(actions.union(workflows)):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        references = (
            workflow_references(document)
            if path in workflows
            else action_references(document)
        )
        for location, ref in references:
            if not is_immutable(location, ref):
                yield f"{path.relative_to(repository)} {location}: {ref!r}"


class TestWorkflowPins(unittest.TestCase):
    def test_maintained_actions_are_immutable(self):
        # mutmut copies this test beneath the checkout in mutants/tests.
        checkout = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=Path(__file__).resolve().parent,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        violations = list(pin_violations(Path(checkout.stdout.rstrip("\n"))))
        self.assertEqual(
            violations, [], "Pin external actions:\n" + "\n".join(violations)
        )

    def test_pins_at_workflow_and_action_boundaries(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        digest = "0123456789abcdef" * 4
        files = {
            ".github/workflows/build.yaml": f"""
                jobs:
                  build:
                    steps:
                      - uses: example/setup@{commit}
                        with:
                          uses: tag-is-an-input
                      - uses: ./.github/actions/composite
                      - uses: ./tools/actions/setup
                      - uses: $/tools/actions/prepare
                      - uses: docker://ghcr.io/example/action@sha256:{digest}
                      - uses: docker://ghcr.io/example/action:latest
                  reusable:
                    uses: example/repo/.github/workflows/build.yml@{commit}
                  drifting:
                    uses: example/repo/.github/workflows/build.yml@main
                  local:
                    uses: $/.github/workflows/build.yml
            """,
            ".github/actions/composite/nested/action.yaml": f"""
                runs:
                  using: composite
                  steps:
                    - uses: $/.github/actions/container
                    - uses: "example/action@v2"
                    - uses: example/action@{commit[:12]}
            """,
            ".github/actions/container/action.yml": f"""
                runs:
                  using: docker
                  image: docker://ghcr.io/example/action@sha256:{digest}
            """,
            ".github/actions/container-tag/action.yml": """
                runs:
                  using: docker
                  image: docker://ghcr.io/example/action:v2
            """,
            ".github/actions/dockerfile/action.yml": """
                runs:
                  using: docker
                  image: Dockerfile
            """,
            "tools/actions/setup/action.yml": """
                runs:
                  using: composite
                  steps:
                    - uses: example/action@main
            """,
            "tools/actions/prepare/action.yaml": """
                runs:
                  using: composite
                  steps:
                    - uses: example/action@v3
            """,
        }
        with TemporaryDirectory() as directory:
            repository = Path(directory)
            subprocess.run(
                ["git", "init", "--quiet"], cwd=repository, check=True, timeout=10
            )
            for name, content in files.items():
                path = repository / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(dedent(content), encoding="utf-8")
            subprocess.run(
                ["git", "add", "--", *files], cwd=repository, check=True, timeout=10
            )
            self.assertEqual(
                list(pin_violations(repository)),
                [
                    ".github/actions/composite/nested/action.yaml "
                    "runs.steps[1].uses: 'example/action@v2'",
                    ".github/actions/composite/nested/action.yaml "
                    f"runs.steps[2].uses: 'example/action@{commit[:12]}'",
                    ".github/actions/container-tag/action.yml "
                    "runs.image: 'docker://ghcr.io/example/action:v2'",
                    ".github/workflows/build.yaml "
                    "jobs.build.steps[5].uses: 'docker://ghcr.io/example/action:latest'",
                    ".github/workflows/build.yaml "
                    "jobs.drifting.uses: 'example/repo/.github/workflows/build.yml@main'",
                    "tools/actions/prepare/action.yaml "
                    "runs.steps[0].uses: 'example/action@v3'",
                    "tools/actions/setup/action.yml "
                    "runs.steps[0].uses: 'example/action@main'",
                ],
            )
