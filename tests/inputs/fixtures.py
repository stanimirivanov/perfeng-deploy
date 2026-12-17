"""Reusable signed stage and registered metadata fixtures."""

import pytest
from cryptography.hazmat.primitives.asymmetric import ec


from activation.stage import (
    REQUIRED,
    Destination,
    recording_processes,
    kubeconfig,
    verdict,
    enroll_keys,
    install_claim,
)


@pytest.fixture
def lab(tmp_path, monkeypatch, checkout):
    destination = Destination()
    recording_processes(monkeypatch, destination)
    registration = kubeconfig(
        tmp_path,
        {"server": "https://unused.invalid", "certificate-authority-data": "test-ca"},
    )
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    return destination, [
        "verify-stage",
        *checkout,
        "--registration",
        registration,
        "--evidence",
        str(evidence),
    ]


@pytest.fixture
def enrolled(lab, tmp_path, capsys):
    destination, command = lab
    rows = verdict(command, capsys, status=1)
    keys = [ec.generate_private_key(ec.SECP256R1()) for _ in REQUIRED]
    owners = list(zip((rows[name] for name in REQUIRED), keys, strict=True))
    enroll_keys(tmp_path, owners)
    claims = {
        name: install_claim(tmp_path, row, key)
        for name, (row, key) in zip(REQUIRED, owners, strict=True)
    }
    return destination, command, rows, keys, claims
