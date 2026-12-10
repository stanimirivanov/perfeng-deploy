"""Offline canaries for the public rehearsal harness boundaries."""

import sys

import pytest

from checkout_rehearsals.support import port_forward


def test_port_forward_ignores_warnings_and_cleans_up(tmp_path):
    marker = tmp_path / "stopped"
    command = [
        sys.executable,
        "-u",
        "-c",
        """import signal, sys, time
from pathlib import Path

def stop(*_):
    Path(sys.argv[1]).touch()
    sys.exit(0)

signal.signal(signal.SIGTERM, stop)
print('warning: Forwarding from 127.0.0.1:8000 -> 443', file=sys.stderr)
print('Forwarding from 127.0.0.1:43125 -> 8080')
while True:
    time.sleep(1)
""",
        str(marker),
    ]
    with port_forward(command, timeout=2) as port:
        assert port == 43125
    assert marker.exists()


def test_port_forward_reports_exit_and_times_out():
    with (
        pytest.raises(AssertionError, match="port-forward exited.*17"),
        port_forward([sys.executable, "-c", "raise SystemExit(17)"], timeout=2),
    ):
        pytest.fail("a prematurely exited forward must not yield an endpoint")
    with (
        pytest.raises(AssertionError, match="port-forward readiness timed out"),
        port_forward(
            [sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.1
        ),
    ):
        pytest.fail("an unready forward must not yield an endpoint")


def test_missing_policy_is_reported_separately_from_generation_timeout():
    from subprocess import CompletedProcess

    from checkout_rehearsals.support import wait_policy

    class Kubernetes:
        def __init__(self, response):
            self.response = response

        def run(self, *args, timeout):
            assert args == (
                "--request-timeout=3s",
                "get",
                "validatingadmissionpolicy",
                "checkout-hold",
                "--ignore-not-found",
                "-o",
                "json",
            )
            assert timeout == 5
            return CompletedProcess(args, 0, stdout=self.response)

    with pytest.raises(AssertionError, match="missing admission policy: checkout-hold"):
        wait_policy(Kubernetes(b""), "checkout-hold", timeout=0.1)
    with pytest.raises(AssertionError, match="generation.*checkout-hold"):
        wait_policy(
            Kubernetes(
                b'{"metadata":{"generation":2},"status":{"observedGeneration":1}}'
            ),
            "checkout-hold",
            timeout=0.1,
        )


def test_kubernetes_denial_reports_status_and_ties_admission_to_named_policy():
    from checkout_rehearsals.support import APP_HOLD, require_denial

    status = {"kind": "Status", "apiVersion": "v1", "status": "Failure"}
    forbidden = {
        **status,
        "code": 403,
        "reason": "Forbidden",
        "message": "sensitive-role-canary",
    }
    invalid = {
        **status,
        "code": 422,
        "reason": "Invalid",
        "details": {
            "causes": [
                {
                    "message": f"ValidatingAdmissionPolicy '{APP_HOLD}' with binding '{APP_HOLD}' denied request: value-canary",
                }
            ]
        },
    }
    assert require_denial((403, forbidden), "installer root patch") == (
        403,
        "Forbidden",
    )
    assert require_denial((422, invalid), "hold", policy=APP_HOLD) == (422, "Invalid")
    with pytest.raises(
        AssertionError, match="expected.*admission.*HTTP 403 / Forbidden"
    ):
        require_denial((403, forbidden), "hold", policy=APP_HOLD)
    with pytest.raises(AssertionError, match="expected.*admission") as error:
        require_denial((422, {**invalid, "details": {}}), "hold", policy=APP_HOLD)
    assert "canary" not in str(error.value)


def test_lost_ack_requires_interception_at_expected_request(tmp_path):
    from subprocess import run

    from checkout_rehearsals.interception import Interception

    substitute = tmp_path / "kubectl"
    substitute.write_text(
        f'#!{sys.executable}\nprint(\'{{"metadata":{{"uid":"server-uid"}}}}\')\n'
    )
    substitute.chmod(0o700)
    prefix = [
        "--kubeconfig",
        str(tmp_path / "writer"),
        "--context",
        "kind-canary",
        "--request-timeout=8s",
    ]
    create = ["create", "--raw", "/expected", "-f", "-"]
    fault = Interception(tmp_path / "fault", str(substitute), prefix, create)
    run(
        [fault.directory / "kubectl", *prefix, "get", "app"],
        check=True,
        capture_output=True,
    )
    with pytest.raises(
        AssertionError, match="expected Kubernetes mutation was never intercepted"
    ):
        fault.single_request()
    result = run(
        [
            fault.directory / "kubectl",
            *prefix,
            *create,
            "--cache-dir",
            str(tmp_path / "cache"),
        ],
        input=b'{"kind":"Application"}',
        capture_output=True,
    )
    assert result.returncode == 0
    record = fault.single_request()
    assert record["body"] == {"kind": "Application"}
    assert record["request"] == create and record["acceptedUid"] == "server-uid"
