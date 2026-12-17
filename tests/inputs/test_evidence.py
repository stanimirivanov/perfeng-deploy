"""Verify stage evidence through public commands."""

from datetime import UTC, datetime
import os
import subprocess

import jwt
import pytest

from handoff.cli import main

from activation.stage import (
    SERVER,
    CA,
    GATE,
    CANARY,
    verdict,
    scope_uri,
    install_claim,
)


@pytest.mark.parametrize(
    "changes",
    [
        {"targetUid": CANARY},
        {"descriptor": CANARY},
        {"stage": "foundations"},
        {"object": {"uid": "foreign", "resourceVersion": "9"}},
        {"object": {"uid": "server-uid", "resourceVersion": "2"}},
        {"consumers": []},
    ],
)
def test_substituted_evidence_scope_refuses(enrolled, capsys, tmp_path, changes):
    _, command, rows, keys, _ = enrolled
    install_claim(tmp_path, rows[SERVER], keys[0], scope=changes)
    assert "scope differs" in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_standard_claim_validity_replaces_the_fixed_age_limit(
    enrolled, capsys, tmp_path
):
    _, command, rows, keys, _ = enrolled
    now = int(datetime.now(UTC).timestamp())
    row, key = rows[SERVER], keys[0]
    assert row["evidenceJWT"]["sub"] == scope_uri(row["evidenceScope"])
    install_claim(tmp_path, row, key, claims={"iat": now - 7200, "exp": now + 120})
    assert verdict(command, capsys)[SERVER]["status"] == "verified"
    for claims, reason in [
        ({"iat": now - 7200, "exp": now}, "expired"),
        ({"iat": now + 300}, "yet valid"),
        ({"nbf": now + 300}, "yet valid"),
        ({"exp": CANARY}, "invalid"),
        ({"exp": float(now + 600)}, "invalid"),
        ({"aud": CANARY}, "audience"),
        ({"iss": CANARY}, "issuer"),
    ]:
        install_claim(tmp_path, row, key, claims=claims)
        assert reason in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_owner_of_a_different_row_cannot_sign(enrolled, capsys, tmp_path):
    _, command, rows, keys, _ = enrolled
    install_claim(tmp_path, rows[CA], keys[0])
    assert "unauthorized" in verdict(command, capsys, status=1)[CA]["remediation"]
    (tmp_path / "stage-owner-jwks.json").unlink()
    assert (
        "enroll the owner" in verdict(command, capsys, status=1)[SERVER]["remediation"]
    )


def test_token_type_and_algorithm_are_fixed(enrolled, capsys):
    _, command, rows, keys, tokens = enrolled
    path = tokens[SERVER]
    claims = jwt.decode(
        path.read_bytes().strip(),
        keys[0].public_key(),
        algorithms=["ES256"],
        audience=rows[SERVER]["evidenceJWT"]["aud"],
    )
    path.write_text(
        jwt.encode(claims, keys[0], algorithm="ES256", headers={"typ": "JWT"})
    )
    assert "token type" in verdict(command, capsys, status=1)[SERVER]["remediation"]
    path.write_text(jwt.encode(claims, None, algorithm="none"))
    assert "invalid" in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_owner_key_is_rechecked_after_observations(enrolled, capsys, tmp_path):
    destination, command, _, _, _ = enrolled

    def withdraw(name):
        if name == GATE:
            (tmp_path / "stage-owner-jwks.json").write_text('{"keys": []}')

    destination.after_read = withdraw
    assert main([*command, "--stage", "preparation"]) == 1
    capture = capsys.readouterr()
    assert "owner enrollment changed" in capture.err and not capture.out


@pytest.mark.parametrize("replace_uid", [False, True])
def test_previous_version_token_cannot_be_replayed(enrolled, capsys, replace_uid):
    destination, command, _, _, _ = enrolled
    assert verdict(command, capsys)[SERVER]["status"] == "verified"
    if replace_uid:
        destination.objects[SERVER] = ("secrets", "replacement-uid")
    else:
        destination.versions[SERVER] = "10"
    assert "scope differs" in verdict(command, capsys, status=1)[SERVER]["remediation"]


def test_changes_during_verification_invalidate_the_verdict(enrolled, capsys):
    destination, command, _, _, _ = enrolled

    def advance(name):
        if name == GATE:
            destination.versions[SERVER] = "10"

    destination.after_read = advance
    assert (
        "version changed" in verdict(command, capsys, status=1)[SERVER]["remediation"]
    )


@pytest.mark.integration
def test_smallstep_issuer_matches_operator_procedure(enrolled, capsys, tmp_path):
    step = os.environ.get("PERFENG_TEST_STEP")
    if not step:
        pytest.skip("set PERFENG_TEST_STEP to the Smallstep executable")
    _, command, rows, keys, tokens = enrolled
    key_path = tmp_path / "synthetic-owner.jwk"
    key_path.write_text(jwt.algorithms.ECAlgorithm.to_jwk(keys[0]))
    claims = rows[SERVER]["evidenceJWT"]
    now = int(datetime.now(UTC).timestamp())
    with tokens[SERVER].open("wb") as out:
        subprocess.run(
            [
                step,
                "crypto",
                "jwt",
                "sign",
                "--alg",
                "ES256",
                "--key",
                str(key_path),
                "--header",
                "typ=perfeng-stage-evidence+jwt",
                "--iss",
                claims["iss"],
                "--aud",
                claims["aud"],
                "--sub",
                claims["sub"],
                "--iat",
                str(now),
                "--exp",
                str(now + 600),
            ],
            stdin=subprocess.DEVNULL,
            stdout=out,
            check=True,
        )
    assert verdict(command, capsys)[SERVER]["status"] == "verified"


def test_unstable_object_without_an_assertion_cannot_request_signing(lab, capsys):
    destination, command = lab

    def replace(name):
        if name == SERVER:
            destination.objects[SERVER] = ("secrets", "replacement")

    destination.after_read = replace
    row = verdict(command, capsys, "foundations", status=1)[SERVER]
    assert row["status"] == "blocked" and "version changed" in row["remediation"]
    assert "evidenceScope" not in row and "evidenceJWT" not in row
