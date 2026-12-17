"""Model Operations withdrawal and independent owner resolution."""

from dataclasses import replace
import json

import pytest

from handoff.errors import Refused
from qualification.e3.recovery import RecordingAPI, Writer


@pytest.fixture
def frozen(trust, sign, tmp_path, attempt):
    api = RecordingAPI(attempt, **trust)

    def pause(point):
        if point == "before:send":
            raise OSError

    with pytest.raises(OSError):
        Writer(api, tmp_path, pause).run(attempt)
    lease = api.snapshot(attempt)
    api.freeze(sign(lease, attempt, "freeze"), attempt, lease)
    return api, lease


@pytest.mark.parametrize(
    "problem", ["issuer", "head", "attempt", "target", "denial", "inflight", "audit"]
)
def test_ambiguous_or_foreign_resolution_fails_closed(sign, frozen, attempt, problem):
    api, lease = frozen
    if problem != "denial":
        with pytest.raises(Refused):
            api.send(attempt, lease, attempt.request())
    actor = "owner"
    if problem == "issuer":
        actor = "operations"
    elif problem == "head":
        lease = replace(lease, head="stale")
    elif problem == "attempt":
        attempt = replace(attempt, attempt="other")
    elif problem == "target":
        attempt = replace(attempt, cluster="other")
    elif problem == "inflight":
        api.outstanding = 1
    elif problem == "audit":
        api.audit_complete = False
    before = api.counts()
    with pytest.raises(Refused):
        api.resolve(
            sign(lease, attempt, "no-effect", "receipt", actor),
            attempt,
            lease,
            "receipt",
        )
    assert api.counts() == before


def test_vanished_effect_is_not_proof_of_no_effect(trust, sign, tmp_path, attempt):
    api = RecordingAPI(attempt, **trust)

    def lose(point):
        if point == "after:send":
            raise OSError

    with pytest.raises(OSError):
        Writer(api, tmp_path, lose).run(attempt)
    lease = api.snapshot(attempt)
    api.freeze(sign(lease, attempt, "freeze"), attempt, lease)
    with pytest.raises(Refused):
        api.send(attempt, lease, attempt.request())
    api.effects.clear()
    with pytest.raises(Refused):
        api.resolve(
            sign(lease, attempt, "no-effect", "decision", "owner"),
            attempt,
            lease,
            "decision",
        )
    assert api.counts()[2:] == (1, 0)
    # Independent readback later locates the original, attributable successor.
    api.effects[attempt] = "effect-1"
    with pytest.raises(Refused):
        api.resolve(
            sign(lease, attempt, "no-effect", "decision", "owner"),
            attempt,
            lease,
            "decision",
        )
    resolved = api.resolve(
        sign(lease, attempt, "confirm", "decision", "owner", observed="effect-1"),
        attempt,
        lease,
        "decision",
    )
    assert resolved.result == "effect-1"
    assert api.counts()[2:] == (1, 0)


def test_transfer_requires_new_authority_and_separate_activation(
    sign, frozen, attempt, tmp_path
):
    api, lease = frozen
    with pytest.raises(Refused):
        api.send(attempt, lease, attempt.request())
    successor = replace(
        attempt, generation=2, principal="writer-2", attempt="next", authorization="new"
    )
    with pytest.raises(Refused):
        api.transfer(
            sign(lease, attempt, "transfer", successor), attempt, lease, successor
        )
    closed = api.resolve(
        sign(lease, attempt, "no-effect", "receipt", "owner"), attempt, lease, "receipt"
    )
    receipt = json.loads(json.loads(api.read(closed.head))["signed"])
    assert (
        receipt["prior"] == lease.head
        and receipt["scope"]["attempt"] == attempt.attempt
    )
    with pytest.raises(Refused):
        api.resolve(
            sign(lease, attempt, "no-effect", "receipt", "owner"),
            attempt,
            lease,
            "receipt",
        )
    for change in (
        dict(cluster="foreign"),
        dict(generation=4),
        dict(authorization="approval"),
        dict(principal=attempt.principal),
        dict(attempt=attempt.attempt),
    ):
        with pytest.raises(Refused):
            api.transfer(
                sign(closed, attempt, "transfer", successor),
                attempt,
                closed,
                replace(successor, **change),
            )
    grant = api.transfer(
        sign(closed, attempt, "transfer", successor), attempt, closed, successor
    )
    with pytest.raises(Refused):
        Writer(api, tmp_path / "next").run(successor)
    api.activate(sign(grant, successor, "activate"), successor, grant)
    assert Writer(api, tmp_path / "next").run(successor) == "effect-1"
    assert api.counts()[1:] == (2, 1, 0)


def test_transfer_rechecks_the_original_effect_before_enabling_successor(
    tmp_path, attempt, trust, sign
):
    api = RecordingAPI(attempt, **trust)
    Writer(api, tmp_path).run(attempt)
    lease = api.snapshot(attempt)
    api.freeze(sign(lease, attempt, "freeze"), attempt, lease)
    with pytest.raises(Refused):
        api.send(attempt, lease, attempt.request())
    successor = replace(
        attempt,
        generation=2,
        principal="next",
        attempt="second",
        authorization="renewed",
    )
    signed = sign(lease, attempt, "transfer", successor)
    api.effects.clear()
    with pytest.raises(Refused):
        api.transfer(signed, attempt, lease, successor)
    api.effects[attempt] = "effect-1"
    grant = api.transfer(signed, attempt, lease, successor)
    api.effects[attempt] = "foreign"
    with pytest.raises(Refused):
        api.activate(sign(grant, successor, "activate"), successor, grant)
    assert api.counts()[1:] == (2, 1, 0)
