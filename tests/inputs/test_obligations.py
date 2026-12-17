"""Verify stage obligations through public commands."""

from handoff.cli import main

from activation.stage import (
    SERVER,
    CA,
    OPTIONAL,
    GATE,
    FUTURE,
    LATER,
    CANARY,
    CLUSTER,
    verdict,
    install_claim,
)


def test_each_due_row_requires_current_owner_evidence(enrolled, capsys):
    destination, command, _, _, claims = enrolled
    rows = verdict(command, capsys)
    assert {name: row["status"] for name, row in rows.items()} == {
        SERVER: "verified",
        CA: "verified",
        GATE: "verified",
        OPTIONAL: "optional-absent",
        FUTURE: "future",
        LATER: "optional-absent",
    }
    assert rows[SERVER]["requirement"]["deadline"] == "foundations"
    assert rows[SERVER]["requirement"]["keys"] == ["s3.json"]
    assert rows[GATE]["requirement"]["producer"]["name"] == "issuer"
    for name, token in claims.items():
        raw = token.read_bytes()
        token.unlink()
        assert verdict(command, capsys, status=1)[name]["status"] == "blocked"
        token.write_bytes(b"invalid")
        assert "invalid" in verdict(command, capsys, status=1)[name]["remediation"]
        token.write_bytes(raw)
    assert all(call[0] == "GET" for call in destination.calls)
    assert not any(path.endswith("/" + FUTURE) for _, path, _ in destination.calls)


def test_new_01_corrects_omitted_server_input_without_writes(
    enrolled, capsys, tmp_path
):
    destination, command, rows, keys, _ = enrolled
    server = destination.objects.pop(SERVER)
    blocked = verdict(command, capsys, "foundations", status=1)
    assert blocked[SERVER]["requirement"]["consumers"][0]["name"] == "seaweedfs"
    assert blocked[SERVER]["status"] == "blocked"
    assert "required object absent" in blocked[SERVER]["remediation"]
    destination.objects[SERVER] = server
    assert (
        "scope differs"
        in verdict(command, capsys, "foundations", status=1)[SERVER]["remediation"]
    )
    install_claim(tmp_path, rows[SERVER], keys[0], scope={"stage": "foundations"})
    assert verdict(command, capsys, "foundations")[SERVER]["status"] == "verified"
    assert {method for method, _, _ in destination.calls} == {"GET"}


def test_root_reads_no_namespace_dependent_rows_and_unknown_or_foreign_targets_refuse(
    lab, capsys
):
    destination, command = lab
    rows = verdict(command, capsys, "root")
    assert set(row["status"] for row in rows.values()) == {"future"}
    assert [path for _, path, _ in destination.calls] == [CLUSTER, CLUSTER]
    assert main([*command, "--stage", CANARY]) == 1
    assert capsys.readouterr().err.endswith(
        "select a stage from the approved release\n"
    )
    destination.cluster_uid = "other-cluster"
    assert main([*command, "--stage", "preparation"]) == 1
    capture = capsys.readouterr()
    assert "differs from registered UID" in capture.err and not capture.out


def test_future_required_consumer_becomes_due(enrolled, capsys):
    _, command, _, _, _ = enrolled
    rows = verdict(command, capsys, "run", status=1)
    for name in (LATER, FUTURE):
        assert "required object absent" in rows[name]["remediation"]
