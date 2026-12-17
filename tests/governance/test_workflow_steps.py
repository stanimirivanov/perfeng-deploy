"""Keep Actions logs readable and exercise the real Cosign download offline."""

from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import subprocess
from threading import Thread

import pytest
import yaml

GITHUB = Path(__file__).resolve().parents[2] / ".github"
URL = "https://github.com/sigstore/cosign/releases/download/v3.0.2/cosign-linux-amd64"
PIN = "46dbdcb5467a3dfec2526923d0b3365e40c8d9dc00ec23d5aca3437449e8cbfd"


def test_action_steps_have_descriptive_labels():
    missing = []
    for path in GITHUB.rglob("*.y*ml"):
        if path.parent.name != "workflows" and path.stem != "action":
            continue
        doc = yaml.safe_load(path.read_text())
        for job, spec in doc.get("jobs", {"action": doc.get("runs", {})}).items():
            for i, step in enumerate(spec.get("steps", [])):
                label = step.get("name", "").strip()
                if (
                    not label
                    or label.startswith(("Run actions/", "actions/"))
                    or ".github/actions/" in label
                ):
                    missing.append((str(path.relative_to(GITHUB)), job, i))
    assert not missing, missing


@pytest.mark.integration
@pytest.mark.parametrize("case", ["transient", "corrupt", "missing", "outage"])
def test_cosign_staging_retries_only_transient_errors(tmp_path, case):
    action = yaml.safe_load((GITHUB / "actions/stage-cosign/action.yml").read_text())
    script = action["runs"]["steps"][0]["run"]
    assert script.count(URL) == script.count(PIN) == 1
    requests = []
    payload = b"synthetic verifier"

    class Download(BaseHTTPRequestHandler):
        def do_GET(self):
            code = 200
            if case == "missing":
                code = 404
            elif case == "outage" or (case == "transient" and not requests):
                code = 504
            requests.append(code)
            self.send_response(code)
            self.end_headers()
            if code == 200:
                self.wfile.write(b"wrong" if case == "corrupt" else payload)

    with HTTPServer(("127.0.0.1", 0), Download) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            local = script.replace(
                URL, f"http://127.0.0.1:{server.server_port}/cosign"
            ).replace(PIN, sha256(payload).hexdigest())
            envfile = tmp_path / "env"
            result = subprocess.run(
                ["bash", "-eo", "pipefail", "-c", local],
                cwd=tmp_path,
                env={
                    "RUNNER_TEMP": str(tmp_path),
                    "GITHUB_ENV": str(envfile),
                    "PATH": "/usr/bin:/bin",
                    "HOME": str(tmp_path),
                },
                capture_output=True,
                timeout=15,
            )
        finally:
            server.shutdown()
            thread.join(2)
    assert (
        requests
        == {
            "transient": [504, 200],
            "corrupt": [200],
            "missing": [404],
            "outage": [504] * 4,
        }[case]
    )
    binary = tmp_path / "bin/cosign"
    if case == "transient":
        assert result.returncode == 0
        assert envfile.read_text().strip() == f"PERFENG_TEST_COSIGN={binary}"
        assert binary.read_bytes() == payload and binary.stat().st_mode & 0o111
    else:
        assert result.returncode != 0 and not envfile.exists()
        assert not binary.exists() or not binary.stat().st_mode & 0o111


def test_publish_requires_the_complete_parallel_handoff():
    workflow = yaml.safe_load((GITHUB / "workflows/handoff.yml").read_text())
    events = workflow[True]  # PyYAML resolves the Actions "on" key as a boolean.
    assert events["push"] == {"branches": ["main"]}
    assert {"pull_request", "schedule", "workflow_dispatch"} <= events.keys()
    jobs = workflow["jobs"]
    assert jobs["combined"]["needs"] == "coverage"
    assert len(set(jobs["coverage"]["strategy"]["matrix"]["group"])) == 2
    publish = jobs["publish"]
    assert set(publish["needs"]) == {"quality", "unit", "installer", "combined"}
    gate = publish["steps"][0]
    assert gate["env"]["RESULTS"] == "${{ toJSON(needs.*.result) }}"
    for result in ("success", "skipped", "failure", "cancelled"):
        statuses = f'["success","success","success","{result}"]'
        check = subprocess.run(
            ["bash", "-ec", gate["run"]],
            env={"RESULTS": statuses},
            capture_output=True,
            timeout=5,
        )
        assert (check.returncode == 0) == (result == "success")


def test_all_uv_bootstraps_are_verified():
    stage = "./.github/actions/stage-uv"
    consumers = []
    for path in GITHUB.rglob("*.yml"):
        doc = yaml.safe_load(path.read_text())
        for job, spec in doc.get("jobs", {"action": doc.get("runs", {})}).items():
            steps = spec.get("steps", [])
            for i, step in enumerate(steps):
                script = step.get("run", "")
                assert "install uv==" not in script
                if "uv sync --locked" in script and "mutation" not in script:
                    assert i and steps[i - 1].get("uses") == stage
                    consumers.append((path.parent.name, path.stem, job))
    assert sorted(consumers) == sorted(
        [
            ("setup-handoff", "action", "action"),
            ("build-candidate", "action", "action"),
            ("workflows", "acquire", "acquire"),
            ("workflows", "acquire", "readback"),
            ("workflows", "mechanism-review", "classify"),
        ]
    )


@pytest.mark.parametrize("valid", [True, False])
def test_uv_digest_precedes_extraction_and_use(tmp_path, valid):
    import tarfile

    stage = yaml.safe_load((GITHUB / "actions/stage-uv/action.yml").read_text())
    script = stage["runs"]["steps"][0]["run"]
    url = "https://github.com/astral-sh/uv/releases/download/0.13.7/uv-x86_64-unknown-linux-gnu.tar.gz"
    pin = "c5221ff41b7892bfc223543883600125f6a47fe845093e0f5bdff4f359196d83"
    assert script.count(url) == script.count(pin) == 1
    binary = tmp_path / "fixture"
    binary.write_text("#!/bin/sh\necho verified\n")
    binary.chmod(0o700)
    archive = tmp_path / "fixture.tgz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(binary, arcname="uv-x86_64-unknown-linux-gnu/uv")
    local = script.replace(url, archive.as_uri())
    if valid:
        local = local.replace(pin, sha256(archive.read_bytes()).hexdigest())
    path = tmp_path / "path"
    result = subprocess.run(
        ["bash", "-c", local],
        cwd=tmp_path,
        env={
            "PATH": "/usr/bin:/bin",
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_PATH": str(path),
        },
        capture_output=True,
        timeout=10,
    )
    if not valid:
        assert result.returncode and not path.exists()
        assert not list(tmp_path.rglob("uv"))
        return
    assert result.returncode == 0
    assert (
        subprocess.check_output(
            ["uv", "--version"], env={"PATH": path.read_text().strip()}, timeout=5
        )
        == b"verified\n"
    )
