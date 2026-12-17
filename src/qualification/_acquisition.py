"""Run the fixed synthetic acquisition qualification checks."""

import base64
from collections.abc import Mapping, Sequence
import os
import re
import sys

from ._acquisition_registry import (
    WriteOutcome,
    check_tenant_b,
    verify_probe_state,
    write_probe,
)
from ._acquisition_transport import (
    Refused,
    RegistryRequest,
    github_get as actions_request,
    registry_request,
)
from ._owner_controls import B, ActionsGet, verify_owner_controls


def _note(message: str) -> None:
    sys.stdout.write(message + "\n")
    sys.stdout.flush()


def _probe_tenant_b(
    send: RegistryRequest, get: ActionsGet, basic: str, disposable: str, revision: str
) -> bool:
    try:
        verify_owner_controls(get, revision, disposable, _note)
    except Refused as refusal:
        _note(f"tenant B: inconclusive. {refusal}")
        return False

    tenant_checks = [
        check_tenant_b(send, basic, package, digest, _note)
        for package, digest in B.items()
    ]
    return all(tenant_checks)


def _probe(
    send: RegistryRequest, get: ActionsGet, basic: str, disposable: str, revision: str
) -> int:
    tag = f"disposable tag {disposable}"
    try:
        data = verify_probe_state(send, basic, disposable)
    except Refused as refusal:
        _note(
            f"inconclusive: {tag}. "
            f"Precheck failed before any manifest PUT was submitted: {refusal}"
        )
        return 1
    outcome, detail = write_probe(send, basic, disposable, data)
    if not _confirm_probe_result(send, basic, disposable, outcome, detail):
        return 1
    if not _probe_tenant_b(send, get, basic, disposable, revision):
        _note(
            f"isolation inconclusive: {tag}. Tenant B checks did not establish isolation"
        )
        return 1
    return 0


def _confirm_probe_result(
    send: RegistryRequest,
    basic: str,
    disposable: str,
    outcome: WriteOutcome,
    detail: str,
) -> bool:
    tag = f"disposable tag {disposable}"
    report = f"{outcome}: {tag}. {detail}"
    if outcome != "denied":
        _note(report + ". See independent readback")
    try:
        verify_probe_state(send, basic, disposable)
    except Refused as refusal:
        if outcome == "denied":
            outcome = "inconclusive"
            report = f"{outcome}: {tag}. {detail}. Postcheck failed"
        else:
            report = f"Postcheck failed for {tag}"
        _note(f"{report}: {refusal}. See independent readback")
    else:
        if outcome == "denied":
            _note(report + ". Original fixture verified and attempted tag absent")
    return outcome == "denied"


def _readback(send: RegistryRequest, basic: str, disposable: str) -> int:
    try:
        verify_probe_state(send, basic, disposable)
    except Refused as refusal:
        sys.stderr.write(
            f"qualification refused: disposable tag {disposable}. {refusal}\n"
        )
        return 1
    _note(f"readback: original fixture verified. Disposable tag {disposable} absent")
    return 0


def run_acquisition(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    send: RegistryRequest = registry_request,
    github_get: ActionsGet = actions_request,
) -> int:
    """Run the probe or independent readback with optional transport adapters."""
    args = list(sys.argv[1:] if argv is None else argv)
    env = os.environ if env is None else env
    usage = "usage: python -I -B -m qualification {probe,readback}"
    if args in (["-h"], ["--help"]):
        sys.stdout.write(usage + "\n")
        return 0
    if len(args) != 1 or args[0] not in {"probe", "readback"}:
        sys.stderr.write(usage + "\n")
        return 2
    mode = args[0]
    try:
        basic, disposable = _workflow_identity(env, mode)
    except Refused as refusal:
        sys.stderr.write(f"qualification refused: {refusal}\n")
        return 2
    if mode == "readback":
        return _readback(send, basic, disposable)
    return _probe(
        send, github_get, basic, disposable, env.get("TENANT_B_CONTROL_REVISION", "")
    )


def _workflow_identity(env: Mapping[str, str], mode: str) -> tuple[str, str]:
    run = env.get("GITHUB_RUN_ID", "")
    attempt = env.get(
        "PROBE_ATTEMPT" if mode == "readback" else "GITHUB_RUN_ATTEMPT", ""
    )
    if not all(re.fullmatch(r"[1-9][0-9]{0,19}", part) for part in (run, attempt)):
        raise Refused("invalid workflow identity")
    actor = env.get("GITHUB_ACTOR", "")
    token = env.get("GH_TOKEN", "")
    if ":" in actor or not all(
        re.fullmatch(r"[!-~]+", value) for value in (actor, token)
    ):
        raise Refused("invalid workflow credential")
    credential = f"{actor}:{token}"
    basic = "Basic " + base64.b64encode(credential.encode()).decode()
    return basic, f"acquisition-probe-{run}-{attempt}"
