"""One matrix for the proposed writer. Only the recording API survives restart."""

from dataclasses import replace
from hashlib import sha256
import json

import pytest

from handoff.errors import Refused
from qualification.e3.recovery import RecordingAPI, Writer


def test_lost_reply_is_observed_without_resending(tmp_path, attempt):
    api = RecordingAPI(attempt)
    with pytest.raises(OSError):
        Writer(api, tmp_path, stop("after:send")).run(attempt)
    assert api.counts() == (2, 1, 1, 0)
    assert Writer(api, tmp_path / "fresh").run(attempt) == "effect-1"
    assert api.counts() == (4, 1, 1, 0)
    assert Writer(api, tmp_path / "other").run(attempt) == "effect-1"
    assert api.counts() == (4, 1, 1, 0)


def stop(boundary):
    def fault(point):
        if point == boundary:
            raise OSError(point)

    return fault


@pytest.mark.parametrize("phase", ["intent", "confirmed"])
@pytest.mark.parametrize(
    "barrier", ["file", "publish", "directory", "api", "readback", "cas"]
)
@pytest.mark.parametrize("side", ["before", "after"])
def test_restart_on_each_side_of_persistence(tmp_path, attempt, phase, barrier, side):
    api = RecordingAPI(attempt)
    with pytest.raises(OSError):
        Writer(api, tmp_path, stop(f"{side}:{phase}:{barrier}")).run(attempt)
    sent = int(phase == "confirmed")
    assert api.counts()[1:] == (sent, sent, 0)
    fresh = Writer(api, tmp_path / "another")
    if phase == "intent" and barrier == "cas" and side == "after":
        with pytest.raises(Refused):
            fresh.run(attempt)
        assert api.counts() == (2, 0, 0, 0)
    else:
        assert fresh.run(attempt) == "effect-1"
        assert api.counts() == (4, 1, 1, 0)
        head = api.snapshot(attempt).head
        raw = api.read(head)
        assert sha256(raw).hexdigest() == head
        assert (
            json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":")).encode()
            + b"\n"
            == raw
        )


@pytest.mark.parametrize(
    "field",
    [
        "cluster",
        "anchor",
        "epoch",
        "descriptor",
        "authorization",
        "attempt",
        "principal",
        "generation",
    ],
)
def test_foreign_target_or_tenure(tmp_path, attempt, field):
    api = RecordingAPI(attempt)
    with pytest.raises(Refused):
        Writer(api, tmp_path).run(replace(attempt, **{field: "foreign"}))
    assert api.counts() == (0, 0, 0, 0)


def test_lone_operator_waits_for_bound_independent_resolution(
    trust, sign, tmp_path, attempt
):
    api = RecordingAPI(attempt, **trust)
    with pytest.raises(OSError):
        Writer(api, tmp_path, stop("before:send")).run(attempt)
    lease = api.snapshot(attempt)
    with pytest.raises(Refused):
        Writer(api, tmp_path / "resume").run(attempt)
    api.freeze(sign(lease, attempt, "freeze"), attempt, lease)
    with pytest.raises(Refused):
        api.send(attempt, lease, attempt.request())
    api.resolve(
        sign(lease, attempt, "no-effect", "receipt-1", "owner"),
        attempt,
        lease,
        "receipt-1",
    )
    assert api.counts()[1:] == (1, 0, 0)


@pytest.mark.parametrize(
    "damage",
    [
        "rollback",
        "corrupt",
        "missing",
        "archive",
        "reordered",
        "mode",
        "foreign",
        "vanished",
    ],
)
def test_damage_keeps_the_original_attempt_held(tmp_path, attempt, damage):
    api = RecordingAPI(attempt)
    genesis = api.snapshot(attempt)
    Writer(api, tmp_path).run(attempt)
    head = api.snapshot(attempt).head
    if damage == "rollback":
        api.lease = genesis
    elif damage == "corrupt":
        api.records[head] += b"!"
    elif damage == "missing":
        del api.records[api.history[0]]
    elif damage == "archive":
        api.archive.clear()
    elif damage == "reordered":
        api.history.reverse()
    elif damage == "mode":
        api.mode = "v1"
    elif damage == "foreign":
        api.effects[attempt] = "other"
    else:
        api.effects.clear()
    with pytest.raises(Refused):
        Writer(api, tmp_path / "recovery").run(attempt)
    assert api.counts() == (4, 1, 1, 0)


def test_torn_detached_file_never_overwritten(tmp_path, attempt):
    api = RecordingAPI(attempt)
    with pytest.raises(OSError):
        Writer(api, tmp_path, stop("after:intent:directory")).run(attempt)
    (path,) = tmp_path.iterdir()
    path.write_bytes(b"partial")
    with pytest.raises(Refused):
        Writer(api, tmp_path).run(attempt)
    assert path.read_bytes() == b"partial"
    assert api.counts() == (0, 0, 0, 0)


@pytest.mark.parametrize(
    "old,new",
    [
        (b"POST", b"PUT"),
        (b"/synthetic", b"/other"),
        (b"initial", b"another"),
        (b"release", b"other"),
        (b"\n", b""),
    ],
)
def test_request_must_match_exact_binding(tmp_path, attempt, old, new):
    api = RecordingAPI(attempt)
    with pytest.raises(OSError):
        Writer(api, tmp_path, stop("before:send")).run(attempt)
    with pytest.raises(Refused):
        api.send(attempt, api.snapshot(attempt), attempt.request().replace(old, new))
    assert api.counts() == (2, 0, 0, 0)
