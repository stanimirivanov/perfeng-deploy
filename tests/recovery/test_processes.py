"""Disjoint client directories with only the recording API shared for recovery."""

from dataclasses import replace
import multiprocessing
from multiprocessing.managers import BaseManager

import pytest

from handoff.errors import Refused
from qualification.e3.recovery import RecordingAPI, Writer

pytestmark = pytest.mark.integration


class Server(BaseManager):
    pass


Server.register("api", RecordingAPI)


@pytest.fixture
def clients(trust, attempt):
    ctx = multiprocessing.get_context("spawn")
    with Server(ctx=ctx) as server:
        yield ctx, server.api(attempt, **trust)


def invoke(api, attempt, path, point, events):
    paused, go = events

    def intercept(boundary):
        if point == boundary:
            paused.set()
            assert go.wait(15)

    try:
        Writer(api, path, intercept).run(attempt)
    except Refused:
        raise SystemExit(2) from None


def finish(process):
    process.join(20)
    if process.is_alive():
        process.kill()
        process.join(5)
        pytest.fail("client failed to stop")
    return process.exitcode


def test_only_acknowledged_cas_winner_dispatches(clients, tmp_path, attempt):
    ctx, api = clients
    go = ctx.Event()
    ready = [ctx.Event(), ctx.Event()]
    workers = [
        ctx.Process(
            target=invoke,
            args=(api, attempt, tmp_path / str(i), "before:intent:cas", (ready[i], go)),
        )
        for i in range(2)
    ]
    for worker in workers:
        worker.start()
    try:
        assert all(event.wait(15) for event in ready)
    finally:
        go.set()
    assert sorted(finish(worker) for worker in workers) == [0, 2]
    assert api.counts() == (4, 1, 1, 0)


def test_paused_old_writer_denied_after_transfer(sign, clients, tmp_path, attempt):
    ctx, api = clients
    ready, go = ctx.Event(), ctx.Event()
    old = ctx.Process(
        target=invoke, args=(api, attempt, tmp_path / "old", "before:send", (ready, go))
    )
    old.start()
    try:
        assert ready.wait(15)
        lease = api.snapshot(attempt)
        api.freeze(sign(lease, attempt, "freeze"), attempt, lease)
        with pytest.raises(Refused):
            api.send(attempt, lease, attempt.request())
        resolved = api.resolve(
            sign(lease, attempt, "no-effect", "independent-no-effect", "owner"),
            attempt,
            lease,
            "independent-no-effect",
        )
        successor = replace(
            attempt,
            generation=2,
            principal="next-writer",
            authorization="new",
            attempt="second",
        )
        grant = api.transfer(
            sign(resolved, attempt, "transfer", successor), attempt, resolved, successor
        )
        api.activate(sign(grant, successor, "activate"), successor, grant)
    finally:
        go.set()
    assert finish(old) == 2
    assert api.counts()[1:] == (2, 0, 0)
    assert Writer(api, tmp_path / "new").run(successor) == "effect-1"
    assert api.counts()[1:] == (3, 1, 0)


def test_process_loss_after_acceptance_recovers_without_replay(
    clients, tmp_path, attempt
):
    ctx, api = clients
    ready, go = ctx.Event(), ctx.Event()
    first = ctx.Process(
        target=invoke,
        args=(api, attempt, tmp_path / "original", "after:send", (ready, go)),
    )
    first.start()
    try:
        assert ready.wait(15)
        assert api.counts() == (2, 1, 1, 0)
    finally:
        first.terminate()
        first.join(10)
    recovery = ctx.Process(
        target=invoke, args=(api, attempt, tmp_path / "fresh", "", (ready, go))
    )
    recovery.start()
    assert finish(recovery) == 0
    assert api.snapshot(attempt).result == "effect-1"
    assert api.counts() == (4, 1, 1, 0)
