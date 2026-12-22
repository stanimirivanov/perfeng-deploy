"""Guard the installed worklist comparison independently of the laptop graph."""

from copy import deepcopy

import pytest

from installer.owners import check_worklist


@pytest.mark.parametrize(
    ("stage", "fault"),
    [
        ("foundations", "whole object"),
        ("preparation", "missing consumer"),
        ("preparation", "extra consumer"),
        ("preparation", "revision"),
        ("preparation", "wrong key"),
        ("preparation", "extra input"),
    ],
)
def test_worklist_requires_each_due_binding(stage, fault):
    consumer = dict(
        application="postgres" if stage == "foundations" else "named-preparation",
        revision="b" * 40,
        namespace="perf-platform",
        kind="StatefulSet" if stage == "foundations" else "Job",
        name="postgres" if stage == "foundations" else "runtime-grants-",
        stage=stage,
        keys=["password"],
        optional=False,
        wholeObject=stage == "foundations",
    )
    expected = dict(
        name="password",
        stage=stage,
        role="Database",
        consumers=[consumer],
        procedure="Maintained delivery",
    )
    actual = deepcopy(expected)
    actual["procedure"] = "Synthetic delivery"
    binding = actual["consumers"][0]
    binding["revision"] = "a" * 40
    rows = [dict(requirement=actual)]
    original = deepcopy(rows)
    check_worklist(rows, stage, [expected])
    assert rows == original
    if fault == "whole object":
        binding["wholeObject"] = False
    elif fault == "missing consumer":
        actual["consumers"].clear()
    elif fault == "extra consumer":
        actual["consumers"].append(dict(binding, name="extra-"))
    elif fault == "revision":
        binding["revision"] = "c" * 40
    elif fault == "wrong key":
        binding["keys"] = ["other"]
    else:
        rows.append(dict(requirement=dict(actual, name="extra")))
    with pytest.raises(AssertionError):
        check_worklist(rows, stage, [expected])
