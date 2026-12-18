"""Retained migration connection checks."""

import json
from concurrent.futures import ThreadPoolExecutor
from stat import S_IMODE
from time import monotonic, sleep

import pytest
from migration_wire import (
    CLUSTER_PATH,
    FENCE_PATH,
    OWNER_PATH,
    PATH,
    SELF_REVIEW_PATH,
    UID,
    MigrationAPI,
    serve,
)

from .client import (
    CHECKSUM,
    parse_report,
    recovery_command,
    replace_migration_kubeconfig,
    run_candidate_cli,
    run_cli,
)
from .evidence import attribution_held, database_observation
from .release import migration_release


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("action", ["preview", "recover"])
def test_installed_migration_keeps_checked_target_when_config_changes(
    wire, tmp_path, action
):
    api, cwd, args, preview, grant, writer, key = wire
    command = args
    if action == "recover":
        command = [*args, "--authorization", str(grant)]
        parse_report(run_candidate_cli(cwd, [*command, "--submit", str(writer)]))
        evidence = database_observation(tmp_path / "readback", preview, api, key)
        command = recovery_command(command, evidence)
    api.calls.clear()
    directory = tmp_path / "replacement"
    directory.mkdir()
    replacement = MigrationAPI(directory, CHECKSUM)
    config = tmp_path / "kubeconfig"
    with serve(directory, replacement) as cluster:
        api.after_get[OWNER_PATH] = lambda: replace_migration_kubeconfig(
            config, cluster
        )
        result = run_cli(cwd, command)
    assert OWNER_PATH not in api.after_get
    assert replacement.calls == []
    assert api.calls and all(method == "GET" for method, _ in api.calls)
    if action == "recover":
        assert attribution_held(result)
        assert api.effects() == 1
    else:
        assert parse_report(result) == preview
        assert not api.requests and not api.fence_requests and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_selects_registered_context(wire, tmp_path):
    api, cwd, args, preview, _, _, _ = wire
    directory = tmp_path / "default"
    directory.mkdir()
    default_api = MigrationAPI(directory, CHECKSUM)
    config = tmp_path / "kubeconfig"
    original = json.loads(config.read_bytes())
    api.calls.clear()
    with serve(directory, default_api) as cluster:
        original["clusters"].append({"name": "default-cluster", "cluster": cluster})
        original["contexts"].append(
            {
                "name": "default-target",
                "context": {"cluster": "default-cluster", "user": "stage-reader"},
            }
        )
        original["current-context"] = "default-target"
        config.write_text(json.dumps(original))
        result = run_cli(cwd, args)
    assert parse_report(result) == preview
    assert ("GET", CLUSTER_PATH) in api.calls
    assert all(method == "GET" for method, _ in api.calls)
    assert default_api.calls == []


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_keeps_reader_snapshot_in_private_tmpdir(
    wire, tmp_path, monkeypatch
):
    api, cwd, args, preview, _, _, _ = wire
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    monkeypatch.setenv("TMPDIR", str(private))
    modes = []
    api.after_get[OWNER_PATH] = lambda: modes.extend(
        S_IMODE(path.stat().st_mode) for path in private.glob("perfeng-migration-*")
    )

    assert parse_report(run_cli(cwd, args)) == preview
    assert modes == [0o600]
    assert list(private.iterdir()) == []


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("empty", [False, True], ids=["missing", "empty"])
def test_installed_migration_refuses_unavailable_tmpdir_before_api(
    wire, tmp_path, monkeypatch, empty
):
    api, cwd, args, _, _, _, _ = wire
    monkeypatch.setenv("TMPDIR", "" if empty else str(tmp_path / "missing"))
    api.calls.clear()

    result = run_cli(cwd, args)
    assert result.returncode == 1 and not result.stdout
    assert api.calls == []


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "credential",
    [
        {"tokenFile": "rotating-token"},
        {
            "exec": {
                "apiVersion": "client.authentication.k8s.io/v1",
                "interactiveMode": "Never",
                "command": "missing-external-credential-helper",
            }
        },
        {"auth-provider": {"name": "external-provider"}},
    ],
    ids=["token-file", "exec", "auth-provider"],
)
def test_installed_migration_refuses_dynamic_reader_before_api(
    wire, tmp_path, credential
):
    api, cwd, args, _, _, _, _ = wire
    config = tmp_path / "kubeconfig"
    updated = json.loads(config.read_bytes())
    updated["users"][0]["user"].update(credential)
    config.write_text(json.dumps(updated))
    api.calls.clear()
    result = run_cli(cwd, args)
    assert result.returncode == 1 and "use a static credential" in result.stderr
    assert api.calls == []


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recorded_migration_post_keeps_verified_binding_after_retarget(wire, tmp_path):
    check_retarget(wire, tmp_path, "after_writer_review")


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_recorded_migration_keeps_binding_after_claim(wire, tmp_path):
    check_retarget(wire, tmp_path, "before_create")


def wait_for_writer(api, ready, future, claimed):
    deadline = monotonic() + 10
    while not ready.exists():
        assert monotonic() < deadline and not future.done()
        sleep(0.01)
    expected = [("GET", CLUSTER_PATH), ("POST", SELF_REVIEW_PATH)]
    if claimed:
        expected.append(("PUT", FENCE_PATH))
    assert api.writer_calls == expected
    assert len(api.fence_requests) == len(api.fence_updates) == int(claimed)
    assert not api.requests and api.effects() == 0


def check_retarget(wire, tmp_path, pause):
    api, cwd, args, preview, grant, writer, _ = wire
    api.ack = "acknowledged"
    directory = tmp_path / "replacement"
    directory.mkdir()
    replacement = MigrationAPI(directory, CHECKSUM)
    gate = tmp_path / "gate"
    gate.mkdir()
    submit = [*args, "--authorization", str(grant), "--submit", str(writer)]
    with serve(directory, replacement) as cluster, ThreadPoolExecutor() as pool:
        claimed = pause == "before_create"
        ready = "ready-to-send" if claimed else "identity-review-complete"
        future = pool.submit(run_candidate_cli, cwd, submit, **{pause: gate})
        try:
            wait_for_writer(api, gate / ready, future, claimed)
            replace_migration_kubeconfig(writer, cluster, token="replacement-token")
        finally:
            (gate / "decision").touch()
        result = parse_report(future.result())
    assert replacement.calls == []
    assert result["submission"] == "acknowledged"
    assert api.writer_calls == [
        ("GET", CLUSTER_PATH),
        ("POST", SELF_REVIEW_PATH),
        ("PUT", FENCE_PATH),
        ("POST", PATH),
    ]
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert api.requests == [
        (PATH, preview["requestBody"].encode("ascii"), "Bearer writer-token")
    ]
    assert api.accepted == [UID] and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "field, diagnostic",
    [
        ("endpoint", "unexpected migration recorder configuration"),
        ("ca", "unexpected migration recorder configuration"),
        ("credential", "unexpected migration recorder configuration"),
        ("cluster_uid", "writer cluster differs"),
        ("username", "authenticated migration creator differs"),
        ("uid", "authenticated migration creator differs"),
    ],
)
def test_recorded_migration_refuses_mismatched_writer_binding(
    wire, tmp_path, field, diagnostic
):
    api, cwd, args, _, grant, writer, _ = wire
    directory = tmp_path / "replacement"
    directory.mkdir()
    replacement = MigrationAPI(directory, CHECKSUM)
    with serve(directory, replacement) as cluster:
        if field in {"endpoint", "ca"}:
            config = json.loads(writer.read_bytes())
            key = "server" if field == "endpoint" else "certificate-authority"
            config["clusters"][0]["cluster"][key] = cluster[key]
            writer.write_text(json.dumps(config))
        elif field == "credential":
            config = json.loads(writer.read_bytes())
            config["users"][0]["user"]["token"] = "different-token"
            writer.write_text(json.dumps(config))
        elif field == "cluster_uid":
            api.writer_cluster_uid = "foreign-cluster"
        else:
            api.writer_identity[field] = "foreign-writer"
        result = run_candidate_cli(
            cwd, [*args, "--authorization", str(grant), "--submit", str(writer)]
        )
    assert result.returncode == 1 and diagnostic in result.stderr
    assert replacement.calls == []
    assert not api.fence_requests and not api.requests and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_refuses_reader_impersonation_before_api(wire, tmp_path):
    api, cwd, args, _, _, _, _ = wire
    config = tmp_path / "kubeconfig"
    selected = json.loads(config.read_bytes())
    selected["users"][0]["user"]["as"] = "different-reader"
    config.write_text(json.dumps(selected))
    api.calls.clear()
    result = run_cli(cwd, args)
    assert result.returncode == 1 and not result.stdout
    assert "without impersonation" in result.stderr
    assert api.calls == []


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "route", [CLUSTER_PATH, SELF_REVIEW_PATH], ids=["cluster", "creator"]
)
def test_recorded_migration_rejects_ambiguous_writer_uid(wire, route, monkeypatch):
    api, cwd, args, _, grant, writer, _ = wire
    operation = "get" if route == CLUSTER_PATH else "post"
    respond = getattr(api, operation)

    def ambiguous(path, data, actor):
        code, reply, *headers = respond(path, data, actor)
        if path == route and actor == "Bearer writer-token":
            raw = json.dumps(reply).encode()
            reply = raw.replace(b'"uid":', b'"uid":"foreign","uid":', 1)
            assert reply != raw
        return code, reply, *headers

    monkeypatch.setattr(api, operation, ambiguous)
    result = run_candidate_cli(
        cwd, [*args, "--authorization", str(grant), "--submit", str(writer)]
    )
    assert result.returncode == 1 and not result.stdout
    assert "ambiguous" in result.stderr and "hold" in result.stderr
    assert api.writer_calls[-1][1] == route
    assert not api.fence_requests and not api.requests and api.effects() == 0
