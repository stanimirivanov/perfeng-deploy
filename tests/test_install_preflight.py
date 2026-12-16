"""Verify the installer through its public command and observe every external probe."""

import json
from pathlib import Path
import shutil
import socket
import subprocess
from unittest.mock import MagicMock

import pytest

from installer.reader import image_release, cold_evidence, metadata
from qualification.e3 import run
from test_e3_qualification import (
    case as writer_case_fixture,
    foundation_release,
    foundation_arguments,
)
from test_stage_verifier import checkout as checkout_fixture

case = writer_case_fixture
checkout = checkout_fixture


@pytest.fixture
def prepared(tmp_path, case, checkout, monkeypatch):
    """Retain a signed fixture, separate registration and scoped writer."""
    foundation_arguments(tmp_path, case, checkout, "registered")
    session = tmp_path / "session"
    session.mkdir()
    for part in ("anonymous", "enrollment"):
        (session / part).symlink_to(tmp_path)
    (session / "workloads").mkdir()
    (session / "workloads/registration.json").symlink_to(tmp_path / "registration")
    registry = tmp_path / "registry"
    registry.mkdir(mode=0o700)
    monkeypatch.setenv("KIND_REGISTRATIONS", str(registry))
    return ["preflight", str(session)]


def host_response(cmd, change):
    """Reject unexpected host commands."""
    if cmd[0] == "tofu":
        assert cmd[1:] == ["version", "-json"]
        return b'{"terraform_version":"1.13.10"}'
    if "info" in cmd:
        return b"linux"
    assert "ps" in cmd
    if change == "mapping" and "--format" in cmd:
        return b"127.0.0.1:18459->443/tcp"
    return b"node" if change == "occupied" else b""


def review(cmd, change):
    verb, resource = cmd[-2:]
    allowed = (verb == "get" and "/" in resource) or (
        verb == "patch"
        and resource.startswith("applications.argoproj.io/")
        and change != "denied"
    )
    if change == "excess" and verb == "list":
        allowed = True
    if (
        change == "missing-read"
        and verb == "get"
        and resource == "secrets/perfeng-control-plane-registry"
    ):
        allowed = False
    return subprocess.CompletedProcess(
        cmd, 0 if allowed else 1, b"yes" if allowed else b"no"
    )


def identity(calls, change):
    name = (
        "other" if change == "actor" else "system:serviceaccount:argocd:workload-sync"
    )
    if len(calls) == 1 or "namespace" not in calls[-2]:
        name = (
            "wrong"
            if change == "observer"
            else "system:serviceaccount:perf-platform:stage-observer"
        )
    return json.dumps({"status": {"userInfo": {"username": name}}}).encode()


def recorder(monkeypatch, change):
    """Allow only the named read operations and synthetic Cosign process."""
    from test_checkout_audit_grant import UID

    calls = []
    original = subprocess.run

    def transport(cmd, **kwargs):
        if str(cmd[0]).endswith("cosign"):
            return subprocess.CompletedProcess(cmd, 0)
        if cmd[0] not in ("docker", "kubectl", "tofu"):
            return original(cmd, **kwargs)
        assert set(kwargs["env"]) == {"PATH", "HOME", "LANG"}
        assert kwargs["timeout"] == 90
        if cmd[0] == "kubectl":
            config = Path(cmd[cmd.index("--kubeconfig") + 1])
            assert config.stat().st_mode & 0o777 == 0o600
            assert config.is_file() and config.parent.stat().st_mode & 0o777 == 0o700
        calls.append(cmd)
        if change == "unavailable":
            return subprocess.CompletedProcess(cmd, 1, b"", b"private-test-diagnostic")
        if cmd[0] in ("docker", "tofu"):
            data = host_response(cmd, change)
        elif "whoami" in cmd:
            data = identity(calls, change)
        elif "can-i" in cmd:
            return review(cmd, change)
        elif "node" in cmd:
            data = b'{"metadata":{"uid":"worker-1"}}'
        else:
            assert cmd[-5:] == ["get", "namespace", "kube-system", "-o", "json"]
            data = json.dumps(
                {"metadata": {"uid": "other" if change == "uid" else UID}}
            ).encode()
        return subprocess.CompletedProcess(cmd, 0, data)

    monkeypatch.setattr(subprocess, "run", transport)
    return calls


@pytest.mark.parametrize("checkout", [foundation_release], indirect=True)
@pytest.mark.parametrize(
    "change",
    [
        "ok",
        "actor",
        "observer",
        "uid",
        "denied",
        "missing-policy",
        "registration",
        "receipt",
        "offline",
    ],
)
def test_enrolled_preflight(prepared, tmp_path, change, monkeypatch, capsys):
    """Refuse invalid inputs before using the target and check permissions without patching."""
    calls = recorder(monkeypatch, change)
    if change == "missing-policy":
        (tmp_path / "policy.dsse.json").unlink()
    if change == "receipt":
        (tmp_path / "receipt.json").write_text("{}")
    if change == "registration":
        (tmp_path / "registration").unlink()
    if change != "offline":
        prepared.extend(["--live-writer", str(tmp_path / "writer")])
    assert run(prepared) == int(change not in ("ok", "offline"))
    output = capsys.readouterr()
    if change in ("offline", "missing-policy", "registration", "receipt"):
        assert not calls
    if change == "ok":
        assert [
            c[-2]
            for c in calls
            if "can-i" in c and c[-1].startswith("applications.argoproj.io/")
        ][:2] == ["get", "patch"]
        assert run(prepared) == 0
        assert capsys.readouterr().out == output.out
    elif change != "offline":
        assert output.err and not output.out


@pytest.mark.parametrize("checkout", [foundation_release], indirect=True)
@pytest.mark.parametrize(
    "change", ["ok", "reserved", "occupied", "mapping", "port", "tools", "mode"]
)
def test_fresh_preflight(prepared, tmp_path, change, monkeypatch):
    """Check vacancy without registering a target or creating nodes."""
    calls = recorder(monkeypatch, change)
    original = shutil.which
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name: (
            original(name) if name == "kubectl" else None if change == "tools" else name
        ),
    )
    probe = MagicMock()
    monkeypatch.setattr(socket, "socket", probe)
    if change == "port":
        probe.return_value.__enter__.return_value.bind.side_effect = OSError()
    registry = tmp_path / "registry"
    if change == "reserved":
        (registry / "perfeng").mkdir()
        (registry / "perfeng/test-disposable.json").write_text("{}")
    if change == "mode":
        registry.chmod(0o755)
    before = list(registry.rglob("*"))
    assert run([*prepared, "--fresh-target", "perfeng/test-disposable"]) == int(
        change != "ok"
    )
    assert before == list(registry.rglob("*"))
    assert all(c[0] in ("docker", "tofu") for c in calls)


@pytest.mark.parametrize("checkout", [foundation_release], indirect=True)
@pytest.mark.parametrize(
    "change",
    [
        "ok",
        "missing-reader",
        "port",
        "live",
        "denied",
        "observer",
        "uid",
        "actor",
        "invalid-registration",
        "unavailable",
    ],
)
def test_installer_preflight(prepared, tmp_path, change, monkeypatch, capsys):
    """Use the retained approval and stop before any target change."""
    from handoff.installer import main

    _prepare_installer_session(tmp_path, change)
    calls = recorder(monkeypatch, change)
    original = shutil.which
    monkeypatch.setattr(
        shutil, "which", lambda tool: original(tool) if tool == "kubectl" else tool
    )
    probe = MagicMock()
    monkeypatch.setattr(socket, "socket", probe)
    if change == "port":
        probe.return_value.__enter__.return_value.bind.side_effect = OSError()
    if change not in ("ok", "missing-reader", "port"):
        _check_live(prepared, tmp_path, change, capsys, calls)
        return
    assert main([*prepared, "--fresh-target", "perfeng/test-disposable"]) == int(
        change != "ok"
    )
    result = capsys.readouterr()
    assert "private-test-reader" not in result.out + result.err
    assert not list((tmp_path / "registry").iterdir())
    if change == "missing-reader":
        assert "Infrastructure" in result.err and "reader enrollment" in result.err
        assert not calls
    elif change == "port":
        assert "Infrastructure" in result.err and "18459" in result.err
    else:
        assert json.loads(result.out)["checked"] == "vacancy"


def _check_live(prepared, tmp_path, change, capsys, calls):
    from handoff.installer import main

    session = tmp_path / "session"
    if change == "invalid-registration":
        (session / "workloads/registration.json").write_text('{"kubeSystemUid": 3}')
    assert main([*prepared, "--live-writer", str(tmp_path / "writer")]) == int(
        change != "live"
    )
    result = capsys.readouterr()
    if change == "live":
        assert json.loads(result.out)["checked"] == "workload-access"
    else:
        assert not result.out and "Traceback" not in result.err
        assert "private-test-diagnostic" not in result.err
        if change != "invalid-registration":
            assert "[checkout-access]" in result.err
    snapshots = {
        Path(c[c.index("--kubeconfig") + 1]) for c in calls if c[0] == "kubectl"
    }
    assert all(
        path.is_relative_to(session) and not path.parent.exists() for path in snapshots
    )
    if change != "invalid-registration":
        assert len(snapshots) == (1 if change in {"observer", "unavailable"} else 2)


def _prepare_installer_session(tmp_path, change):
    session = tmp_path / "session"
    session.chmod(0o700)
    retained = session / "anonymous"
    retained.unlink()
    retained.mkdir()
    for name in (
        "receipt.json",
        "approval-membership.json",
        "approval.dsse.json",
        "layout",
    ):
        (retained / name).symlink_to(tmp_path / name)
    if change != "missing-reader":
        reader = tmp_path / "control-plane-image-reader"
        reader.write_text("private-test-reader")
        reader.chmod(0o600)


@pytest.mark.parametrize("checkout", [image_release], indirect=True)
@pytest.mark.parametrize("change", ["ok", "missing-read", "excess", "denied"])
def test_scoped_permissions(prepared, tmp_path, change, monkeypatch, capsys):
    from handoff.installer import main

    _prepare_installer_session(tmp_path, change)
    calls = recorder(monkeypatch, change)
    code = main([*prepared, "--live-writer", str(tmp_path / "writer")])
    result = capsys.readouterr()
    assert code == int(change != "ok"), result.err
    assert any("secrets/perfeng-control-plane-registry" in cmd for cmd in calls)
    if change != "ok":
        assert "Infrastructure" in result.err and not result.out


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [image_release], indirect=True)
@pytest.mark.parametrize(
    "change",
    ["ok", "secret", "worker", "target", "expired", "image", "warm", "recorded", "uid"],
)
def test_cold_checkpoint(prepared, tmp_path, change, monkeypatch, capsys):
    from handoff.installer import main

    _prepare_installer_session(tmp_path, change)
    cold_evidence(tmp_path, change)
    recorder(monkeypatch, change)
    metadata(monkeypatch, change)
    code = main([*prepared, "--cold-worker"])
    result = capsys.readouterr()
    assert code == int(change != "ok"), result.err
    if change == "ok":
        assert json.loads(result.out)["secretUid"] == "original"
    else:
        assert not result.out and "cold-worker" in result.err


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [image_release], indirect=True)
@pytest.mark.parametrize(
    "change", ["ok", "digest", "permission", "offline", "malformed", "permissions"]
)
def test_private_reader(prepared, tmp_path, change, monkeypatch, capsys):
    from handoff.installer import main
    from installer.reader import registry_fixture, IMAGE
    from acquisition_wire import fixture_transport

    _prepare_installer_session(tmp_path, change)
    calls = recorder(monkeypatch, change)
    reader = tmp_path / "control-plane-image-reader"
    if change != "malformed":
        reader.write_text(json.dumps(dict(username="actor", token="job-canary")))
    if change == "permissions":
        reader.chmod(0o644)
    with (
        registry_fixture(tmp_path, change) as (port, cert, requests),
        fixture_transport(0 if change == "offline" else port, cert),
    ):
        code = main([*prepared, "--image-reader"])
    output = capsys.readouterr()
    assert code == int(change != "ok"), output.err
    assert "job-canary" not in output.out + output.err
    assert not calls and not list((tmp_path / "registry").iterdir())
    if change == "ok":
        assert json.loads(output.out)["image"] == IMAGE
        assert len(requests) == 3
    else:
        assert not output.out and "Infrastructure" in output.err
