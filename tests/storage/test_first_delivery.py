"""Signed SOPS delivery through the source-only writer and owner routes."""

from io import BytesIO, TextIOWrapper
import sys
import subprocess
import os
import json
import pytest
from storage.dispatch import (
    case as stage_case,
    writer_case,
    write,
    transport_reply,
    audit_events,
)
from storage.first_delivery import seal
from qualification.e3 import run

case = stage_case


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("PERFENG_TEST_SOPS"), reason="requires pinned SOPS"
)
def test_signed_server_delivery_lost_reply_and_recovery(
    tmp_path, case, monkeypatch, capsys
):
    """Use real operator and recovery keys, with only Kubernetes recorded."""
    args = writer_case(tmp_path, case)
    trust = tmp_path / "enrolled/first-create"
    path = seal(tmp_path, trust, case["package"])
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    for name in ("storage.json", "recovery.age"):
        (fresh / name).write_bytes((trust / name).read_bytes())
        if name == "recovery.age":
            (trust / name).unlink()
    original = subprocess.run
    sends = []

    def record(cmd, **kwargs):
        if "decrypt" in cmd:
            return original(cmd, **kwargs)
        if "patch" in cmd or cmd[0] == "curl":
            sends.append(cmd[0])
        return transport_reply(
            "spent" if len(sends) >= 2 and cmd[0] != "curl" else "reply-lost",
            case,
            cmd,
            kwargs,
        )

    monkeypatch.setattr(subprocess, "run", record)
    assert run(args) == 1
    assert "unacknowledged" in capsys.readouterr().err
    monkeypatch.chdir(fresh)
    assert run(args) == 1
    assert "spent" in capsys.readouterr().err
    (trust / "operator.age").unlink()
    audit = fresh / "audit"
    audit.write_text("\n".join(map(json.dumps, audit_events())))
    monkeypatch.setattr(
        sys, "stdin", TextIOWrapper(BytesIO(json.dumps(case["obj"]).encode()))
    )
    assert (
        run(
            [
                "observe",
                "--stage",
                write(fresh / "stage", case["stage"]),
                "--claim",
                write(fresh / "claim", case["claim"]),
                "--package",
                str(path),
                "--enrollment",
                str(fresh),
                "--audit",
                str(audit),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["object"] == {
        "uid": "original",
        "resourceVersion": "4",
    }
    assert sends == ["kubectl", "curl"]
