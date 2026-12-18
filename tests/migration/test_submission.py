"""Retained migration submission checks."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import monotonic, sleep

import pytest
from migration_wire import (
    UID,
)

from .client import (
    assert_stopped_before_create,
    parse_report,
    recovery_command,
    run_candidate_cli,
    run_cli,
    separate_command,
)
from .release import migration_release


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
def test_installed_migration_refuses_submit_without_api_calls(wire, tmp_path):
    api, _, args, _, grant, writer, _ = wire
    fresh, submit = separate_command(
        tmp_path, [*args, "--authorization", str(grant), "--submit", str(writer)]
    )
    api.calls.clear()
    result = run_cli(fresh, submit)
    assert result.returncode == 1 and "migration submission is held" in result.stderr
    assert not api.calls and not api.fence_requests and not api.requests
    assert not api.accepted and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("fault", ["redirect", "retry"])
def test_migration_does_not_follow_redirect_or_resend(wire, fault):
    api, cwd, args, _, grant, writer, _ = wire
    api.ack = fault
    result = parse_report(
        run_candidate_cli(
            cwd, [*args, "--authorization", str(grant), "--submit", str(writer)]
        )
    )
    assert result["submission"] == "unacknowledged"
    assert len(api.requests) == 1 and not api.accepted and api.effects() == 0
    assert not any(path == "/unbound" for _, path in api.calls)


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize(
    "fault",
    [
        "lost",
        "wrong-uid",
        "wrong-digest",
        "stale-version",
        "numeric-immutable",
        "duplicate-immutable",
        "missing-version",
    ],
)
def test_unverified_fence_response_never_dispatches(wire, tmp_path, fault):
    api, cwd, args, _, grant, writer, _ = wire
    command = [*args, "--authorization", str(grant)]
    submit = [*command, "--submit", str(writer)]
    api.fence_ack = fault
    result = run_candidate_cli(cwd, submit)
    assert result.returncode == 1 and "fence was not acknowledged" in result.stderr

    fresh, replay = separate_command(tmp_path, submit)
    api.calls.clear()
    result = run_candidate_cli(fresh, replay)
    assert (
        result.returncode == 1
        and "fence unavailable, changed or consumed" in result.stderr
    )
    assert all(method == "GET" for method, _ in api.calls)
    evidence = str(tmp_path / "unavailable-observation")
    api.calls.clear()
    result = run_cli(fresh, recovery_command(replay[:-2], evidence))
    assert result.returncode == 1 and "Job is absent" in result.stderr
    assert all(method == "GET" for method, _ in api.calls)
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    assert not api.requests and not api.accepted and api.effects() == 0


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("stop", [False, True, "withdrawn"])
def test_fresh_process_holds_while_dispatch_winner_is_paused(wire, tmp_path, stop):
    api, cwd, args, _, grant, writer, _ = wire
    submit = [*args, "--authorization", str(grant), "--submit", str(writer)]
    fresh, replay = separate_command(tmp_path, submit)
    gate = tmp_path / "gate"
    gate.mkdir()
    deadline = monotonic() + 10
    with ThreadPoolExecutor() as pool:
        winner = pool.submit(run_candidate_cli, cwd, submit, before_create=gate)
        try:
            while not (gate / "ready-to-send").exists():
                assert monotonic() < deadline and not winner.done()
                sleep(0.01)
            assert len(api.fence_requests) == len(api.fence_updates) == 1
            assert_stopped_before_create(api, fresh, replay)
        finally:
            if stop == "withdrawn":
                api.withdrawn = True
            if stop is True:
                (gate / "stop").touch()
            (gate / "decision").touch()
        result = winner.result()
    assert len(api.fence_requests) == len(api.fence_updates) == 1
    check_resume(api, stop, result, fresh, replay)


def check_resume(api, stop, result, fresh, replay):
    if stop == "withdrawn":
        assert parse_report(result)["submission"] == "unacknowledged"
        assert len(api.requests) == 1
        assert run_candidate_cli(fresh, replay).returncode == 1
        assert len(api.requests) == len(api.fence_updates) == 1
        assert not api.accepted and api.effects() == 0
    elif stop:
        assert result.returncode == 75
        assert_stopped_before_create(api, fresh, replay)
    else:
        assert parse_report(result)["state"] == "observe"
        assert len(api.requests) == 1 and api.accepted == [UID] and api.effects() == 1


@pytest.mark.integration
@pytest.mark.parametrize("checkout", [migration_release], indirect=True)
@pytest.mark.parametrize("attempt", ["first", "different-name"])
def test_competing_migrations_share_only_the_api(wire, tmp_path, attempt):
    api, cwd, args, _, grant, writer, _ = wire
    primary = [*args, "--authorization", str(grant), "--submit", str(writer)]
    alternate_cwd, alternate = separate_command(tmp_path, primary)
    alternate[alternate.index("--attempt") + 1] = attempt
    if attempt == "first":
        api.readers = Barrier(2)
    with ThreadPoolExecutor() as pool:
        first = pool.submit(run_candidate_cli, cwd, primary)
        second = pool.submit(run_candidate_cli, alternate_cwd, alternate)
        first_result, second_result = first.result(), second.result()
    if attempt == "first":
        winner, loser = sorted(
            (first_result, second_result), key=lambda r: r.returncode
        )
        assert parse_report(winner)["state"] == "observe"
        assert loser.returncode == 1 and "fence was not acknowledged" in loser.stderr
        assert len(api.fence_requests) == 2
    else:
        assert parse_report(first_result)["state"] == "observe"
        assert second_result.returncode == 1, second_result.stderr
        assert "authorization differs" in second_result.stderr
        assert len(api.fence_requests) == 1
    assert len(api.fence_updates) == 1 and len(api.requests) == 1
    assert api.accepted == [UID] and api.effects() == 1
