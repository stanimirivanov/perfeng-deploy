"""Check GitHub Actions references in the maintained workflows and actions."""

import re
import unittest
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from textwrap import dedent

import yaml


GITHUB = Path(__file__).resolve().parents[1] / ".github"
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


def pin_violations(github):
    workflows = [
        path
        for path in (github / "workflows").glob("*")
        if path.suffix in {".yml", ".yaml"}
    ]
    actions = [
        path
        for path in (github / "actions").rglob("action.*")
        if path.name in {"action.yml", "action.yaml"}
    ]
    for path in sorted(workflows + actions):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        references = (
            workflow_references(document)
            if path in workflows
            else action_references(document)
        )
        for location, ref in references:
            if not is_immutable(location, ref):
                yield f"{path.relative_to(github.parent)} {location}: {ref!r}"


class TestWorkflowPins(unittest.TestCase):
    def test_maintained_actions_are_immutable(self):
        violations = list(pin_violations(GITHUB))
        self.assertEqual(
            violations, [], "Pin external actions:\n" + "\n".join(violations)
        )

    def test_pins_at_workflow_and_action_boundaries(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        digest = "0123456789abcdef" * 4
        files = {
            "workflows/build.yaml": f"""
                jobs:
                  build:
                    steps:
                      - uses: example/setup@{commit}
                        with:
                          uses: tag-is-an-input
                      - uses: ./.github/actions/composite
                      - uses: docker://ghcr.io/example/action@sha256:{digest}
                      - uses: docker://ghcr.io/example/action:latest
                  reusable:
                    uses: example/repo/.github/workflows/build.yml@{commit}
                  drifting:
                    uses: example/repo/.github/workflows/build.yml@main
                  local:
                    uses: $/.github/workflows/build.yml
            """,
            "actions/composite/nested/action.yaml": f"""
                runs:
                  using: composite
                  steps:
                    - uses: $/.github/actions/container
                    - uses: "example/action@v2"
                    - uses: example/action@{commit[:12]}
            """,
            "actions/container/action.yml": f"""
                runs:
                  using: docker
                  image: docker://ghcr.io/example/action@sha256:{digest}
            """,
            "actions/container-tag/action.yml": """
                runs:
                  using: docker
                  image: docker://ghcr.io/example/action:v2
            """,
            "actions/dockerfile/action.yml": """
                runs:
                  using: docker
                  image: Dockerfile
            """,
        }
        with TemporaryDirectory() as directory:
            github = Path(directory) / ".github"
            for name, content in files.items():
                path = github / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(dedent(content), encoding="utf-8")
            self.assertEqual(
                list(pin_violations(github)),
                [
                    ".github/actions/composite/nested/action.yaml "
                    "runs.steps[1].uses: 'example/action@v2'",
                    ".github/actions/composite/nested/action.yaml "
                    f"runs.steps[2].uses: 'example/action@{commit[:12]}'",
                    ".github/actions/container-tag/action.yml "
                    "runs.image: 'docker://ghcr.io/example/action:v2'",
                    ".github/workflows/build.yaml "
                    "jobs.build.steps[3].uses: 'docker://ghcr.io/example/action:latest'",
                    ".github/workflows/build.yaml "
                    "jobs.drifting.uses: 'example/repo/.github/workflows/build.yml@main'",
                ],
            )
