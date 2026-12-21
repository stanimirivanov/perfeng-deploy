"""Verify the installer through its public command and observe every external probe."""

from collections import Counter
from contextlib import nullcontext
from importlib.resources import files
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
from unittest.mock import MagicMock

import pytest

from installer.proposals import read_only
from installer.host import VERSIONS, host_response
from installer.reader import image_release, cold_evidence, metadata
from activation.session import enroll
from activation.stage import checkout as checkout
from checkout_fixtures import foundation_release
from inputs.observer import UID
from installer.access import (
    APP,
    EXTRA,
    MISSING,
    PULL,
    access_release,
    expected_reviews,
    kubernetes,
)


@pytest.fixture
def prepared(tmp_path, checkout, monkeypatch):
    """Retain a signed fixture, separate registration and scoped writer."""
    session = tmp_path / "session"
    session.mkdir()
    for part in ("anonymous", "enrollment"):
        (session / part).symlink_to(tmp_path)
    registration = enroll(session, UID, checkout[1])
    (tmp_path / "registration").symlink_to(registration)
    (tmp_path / "writer").symlink_to(session / "activation/sync.kubeconfig")
    registry = tmp_path / "registry"
    registry.mkdir(mode=0o700)
    monkeypatch.setenv("KIND_REGISTRATIONS", str(registry))
    return ["preflight", str(session)]


def recorder(monkeypatch, change, reviews=None):
    """Allow only the named read operations and synthetic Cosign process."""

    calls = []
    if reviews is None:
        reviews = []
    original = subprocess.run
    if "PERFENG_TEST_SOPS" in os.environ:
        monkeypatch.setenv("PERFENG_SOPS", os.environ["PERFENG_TEST_SOPS"])

    def transport(cmd, **kwargs):
        if str(cmd[0]).endswith("cosign"):
            return subprocess.CompletedProcess(cmd, 0)
        if cmd[0] not in ("docker", "kubectl", "tofu") and tuple(cmd) not in VERSIONS:
            return original(cmd, **kwargs)
        local_env = dict(kwargs["env"])
        if cmd[0] == "tofu":
            assert local_env.pop("CHECKPOINT_DISABLE") == "1"
        assert set(local_env) == {"PATH", "HOME", "LANG"}
        assert kwargs["timeout"] == 90
        calls.append(cmd)
        if change == "unavailable":
            return subprocess.CompletedProcess(cmd, 1, b"", b"private-test-diagnostic")
        if cmd[0] != "kubectl":
            data = host_response(cmd, change)
        else:
            return kubernetes(cmd, kwargs.get("input"), change, reviews)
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
    from qualification.e3 import run

    reviews = []
    calls = recorder(monkeypatch, change, reviews)
    if change == "missing-policy":
        (tmp_path / "policy.dsse.json").unlink()
    if change == "receipt":
        (tmp_path / "receipt.json").write_text("{}")
    if change == "registration":
        (tmp_path / "session/workloads/registration.json").unlink()
    if change != "offline":
        prepared.extend(["--live-writer", str(tmp_path / "writer")])
    assert run(prepared) == int(change not in ("ok", "offline"))
    output = capsys.readouterr()
    if change in ("offline", "missing-policy", "registration", "receipt"):
        assert not calls
    if change == "ok":
        for verb in ("get", "patch"):
            assert (
                "writer",
                "argocd",
                verb,
                APP + "perfeng-checkout-439-seaweedfs",
            ) in reviews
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
    from qualification.e3 import run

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
    assert all(c[0] in ("docker", "tofu") or tuple(c) in VERSIONS for c in calls)


@pytest.mark.parametrize("checkout", [foundation_release], indirect=True)
@pytest.mark.parametrize(
    "fault",
    [
        ("missing-ssl", "curl"),
        ("wrong-client", "psql"),
        ("broken-openssl", "openssl"),
        ("malformed-tofu", "tofu"),
        ("broken-docker", "Docker"),
    ],
)
def test_local_tool_refusal(prepared, tmp_path, fault, monkeypatch, capsys):
    """Stop before a reservation or live read, without exposing tool diagnostics."""
    from handoff.installer import main

    change, tool = fault
    _prepare_installer_session(tmp_path, "ok")
    calls = recorder(monkeypatch, change)
    original = shutil.which
    monkeypatch.setattr(
        shutil, "which", lambda name: original(name) if name == "kubectl" else name
    )
    assert main([*prepared, "--fresh-target", "perfeng/test-disposable"]) == 1
    result = capsys.readouterr()
    assert not result.out and "private-test-diagnostic" not in result.err
    assert "[checkout-host]: Infrastructure:" in result.err and tool in result.err
    assert "fresh shell" in result.err
    assert not list((tmp_path / "registry").iterdir())
    assert all(tuple(c) in VERSIONS or c[0] == "tofu" or "info" in c for c in calls)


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


@pytest.fixture
def installed_access(prepared, tmp_path, change):
    if site := os.environ.get("INSTALLER_SITE"):
        assert Path(str(files("handoff.installer"))).is_relative_to(site)
    _prepare_installer_session(tmp_path, change)
    return [*prepared, "--live-writer", str(tmp_path / "writer")]


@pytest.fixture
def access_reviews(installed_access, change, monkeypatch, capsys, record_property):
    """Run the operator command and retain only counts in the wheel report."""
    from handoff.installer import main

    reviews = []
    calls = recorder(monkeypatch, change, reviews)
    with (
        read_only(Path(installed_access[1]), monkeypatch)
        if change == "ok"
        else nullcontext()
    ):
        code = main(installed_access)
    result = capsys.readouterr()
    assert code == int(change != "ok"), result.err
    assert "private-test-diagnostic" not in result.err + result.out
    assert (
        "test-token" not in result.err + result.out
        and "sync-token" not in result.err + result.out
    )
    assert len(calls) == len(reviews) + 3
    assert sum("whoami" in call for call in calls) == 2
    assert sum("kube-system" in call for call in calls) == 1
    record_property("access_reviews", len(reviews))
    if change == "ok":
        verdict = json.loads(result.out)
        assert (
            verdict
            == dict(
                checked="workload-access",
                targetUid=UID,
                result="passed",
                owner="Infrastructure",
                descriptor=json.loads(
                    (Path(installed_access[1]) / "anonymous/receipt.json").read_bytes()
                )["descriptor"].split("@")[1],
                nextAction="Refresh workload evidence before guarded sync",
            )
            and not result.err
        )
    else:
        assert not result.out and "[checkout-access]" in result.err
        assert "Infrastructure" in result.err and "repeat preflight" in result.err
        if change in EXTRA or change in MISSING or change == "denied":
            assert "unexpected permission" in result.err
        else:
            assert "inconclusive review" in result.err
        if change in EXTRA or change in MISSING:
            assert reviews[-1] == (EXTRA | MISSING)[change]
    return reviews


@pytest.mark.parametrize("checkout", [image_release], indirect=True)
@pytest.mark.parametrize(
    "change",
    [
        "ok",
        "missing-read",
        "excess",
        "denied",
        "observer-patch",
        "writer-read",
        "root-patch",
        "missing-get",
        "broad-patch",
    ],
)
def test_scoped_permissions(access_reviews, change):
    assert ("observer", "perf-platform", "get", PULL) in access_reviews
    if change == "denied":
        assert access_reviews[-1] == ("writer", "argocd", "patch", APP + "service")


@pytest.mark.parametrize("checkout", [access_release], indirect=True)
@pytest.mark.parametrize(
    "change",
    [
        "ok",
        "foundation-patch",
        "run-only",
        "writer-future",
        "writer-update",
        "writer-watch",
        "observer-update",
        "missing-controller",
    ],
)
def test_named_permissions(access_reviews, change, record_property):
    if change == "ok":
        assert Counter(access_reviews) == Counter(expected_reviews())
        record_property("proposal", "checkout-workload-sync-dispatch")


@pytest.mark.parametrize("checkout", [image_release], indirect=True)
@pytest.mark.parametrize(
    "change",
    [
        "timeout",
        "malformed",
        "wrong-request",
        "no-answer",
        "false-like",
        "evaluation-deny",
        "transport-error",
        "evaluation-allow",
        "conflict",
    ],
)
def test_indeterminate_review(access_reviews, change):
    if change not in ("evaluation-allow", "conflict"):
        assert access_reviews[-1] == EXTRA["writer-read"]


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
        assert (tmp_path / "session/image-reader.json").read_text() == output.out
        assert len(requests) == 3
    else:
        assert not output.out and "Infrastructure" in output.err
