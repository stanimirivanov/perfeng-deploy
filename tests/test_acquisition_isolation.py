"""Exercise the hosted qualification entry point with synthetic registry responses."""

import hashlib
from pathlib import Path
import runpy
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def probe(monkeypatch):
    module = runpy.run_path(str(ROOT / "qualification/acquisition.py"))
    fn = module["qualify"]
    monkeypatch.setitem(
        fn.__globals__, "ORIGINAL", "sha256:" + hashlib.sha256(b"fixture").hexdigest()
    )
    return fn


@pytest.mark.parametrize(
    "case",
    [
        ("probe", (404, 403), 403, b"fixture", True),
        ("probe", (200, 404), 403, b"fixture", False),
        ("probe", (404, 200), 403, b"fixture", False),
        ("probe", (401, 404), 403, b"fixture", False),
        ("probe", (404, 404), 401, b"fixture", False),
        ("probe", (500, 404), 403, b"fixture", False),
        ("probe", (404, 404), 404, b"fixture", False),
        ("probe", (404, 404), 201, b"fixture", False),
        ("probe", (404, 404), 403, b"altered", False),
        ("readback", (), None, b"fixture", True),
        ("readback", (), None, b"altered", False),
    ],
)
def test_registry_outcomes(probe, case):
    mode, b_status, write, after, success = case
    config = probe.__globals__
    writes = []
    observed = []

    def send(method, path, auth, body=None):
        if path.startswith("/token?"):
            assert auth == "Basic synthetic"
            scope = parse_qs(urlsplit(path).query)["scope"][0]
            return 200, ('{"token":"' + scope + '"}').encode()
        package, ref = path.removeprefix("/v2/").split("/manifests/")
        if package in config["B"]:
            assert ref == config["B"][package]
            assert auth == f"Bearer repository:{package}:pull"
            observed.append(package)
            return b_status[len(observed) - 1], b""
        assert package == config["A"]
        if method == "PUT":
            assert auth == f"Bearer repository:{package}:pull,push"
            assert ref == "acquisition-probe-1-2" and body == b"fixture"
            writes.append(ref)
            return write, b""
        assert auth == f"Bearer repository:{package}:pull"
        if ref == "acquisition-probe-1-2":
            return (200 if writes and write == 201 else 404), b""
        assert ref in (config["TAG"], config["ORIGINAL"])
        return 200, after if writes or mode == "readback" else b"fixture"

    if success:
        probe(send, "Basic synthetic", "acquisition-probe-1-2", mode)
    else:
        with pytest.raises(ValueError):
            probe(send, "Basic synthetic", "acquisition-probe-1-2", mode)
    assert observed == (list(config["B"]) if mode == "probe" else [])
    assert len(writes) == int(mode == "probe")


def test_workflow_binds_readback_to_probe_attempt():
    jobs = yaml.safe_load((ROOT / ".github/workflows/acquire.yml").read_text())["jobs"]
    acquire = jobs["acquire"]
    observer = jobs["readback"]
    for job in (acquire, observer):
        assert job["permissions"] == {"contents": "read", "packages": "read"}
        assert "github.ref_protected" in job["if"]
    steps = acquire["steps"]
    index = next(i for i, step in enumerate(steps) if step.get("id") == "isolation")
    assert steps[index]["if"] == "inputs.qualify_access"
    assert steps[index + 1]["name"] == "Upload encrypted handoff"
    assert observer["needs"] == "acquire" and "always()" in observer["if"]
    assert (
        observer["steps"][-1]["env"]["PROBE_ATTEMPT"]
        == "${{ needs.acquire.outputs.probe_attempt }}"
    )
