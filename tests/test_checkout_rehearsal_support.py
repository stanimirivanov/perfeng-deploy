"""Offline canaries for the public rehearsal harness boundaries."""

import os
import sys
import time
from types import SimpleNamespace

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
    with pytest.raises(AssertionError, match="requires native authorization evidence"):
        require_denial((403, forbidden), "installer root patch")
    authorization = {"actor": "checkout-installer", "authorization": "denied"}
    assert require_denial(
        (403, forbidden), "installer root patch", authorization=authorization
    ) == {"httpCode": 403, "reason": "Forbidden", "layer": "rbac", **authorization}
    assert require_denial((422, invalid), "hold", policy=APP_HOLD) == {
        "httpCode": 422,
        "reason": "Invalid",
        "layer": "admission",
        "policy": APP_HOLD,
        "binding": APP_HOLD,
    }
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
    target = SimpleNamespace(
        kubectl=str(substitute), context=prefix[3], kubeconfig=tmp_path / "observer"
    )
    fault = Interception(
        tmp_path / "fault",
        target,
        tmp_path / "writer",
        (create, {"kind": "Application"}),
    )
    run(
        [
            fault.directory / "kubectl",
            *prefix,
            "get",
            "applications.argoproj.io",
            "root",
            "--namespace",
            "argocd",
            "--ignore-not-found",
            "-o",
            "json",
            "--cache-dir",
            tmp_path / "cache",
        ],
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


def test_handoff_failure_kills_descendants_even_after_leader_exits(tmp_path):
    import signal
    from subprocess import TimeoutExpired

    from checkout_rehearsals.support import HandoffCLI

    (tmp_path / "handoff.py").write_text(
        "import subprocess, sys\n"
        "subprocess.Popen([sys.executable, '-c', "
        "'from pathlib import Path; import time; "
        'time.sleep(2); Path("late-write").touch()\'])\n'
        "raise SystemExit(17)\n"
    )
    cli = HandoffCLI(tmp_path)
    with (
        pytest.raises(TimeoutExpired),
        cli.start(cwd=tmp_path, intercept=None) as process,
    ):
        process.communicate(timeout=0.25)
    assert process.returncode == 17
    with cli.start(cwd=tmp_path, intercept=None) as process:
        assert process.pid == os.getpgid(process.pid)
        assert process.pid == os.getsid(process.pid)
        cli.interrupt(process)
        stdout, _ = process.communicate(timeout=1)
    assert process.returncode == -signal.SIGKILL and not stdout
    time.sleep(2)
    assert not (tmp_path / "late-write").exists()


@pytest.mark.parametrize(
    "unexpected",
    [
        ["delete", "applications.argoproj.io", "root"],
        ["--namespace", "argocd", "patch", "applications.argoproj.io", "root"],
        ["scale", "deployment/root", "--replicas=0"],
        ["create", "--raw", "/unexpected", "-f", "-"],
        ["get", "--raw", "/unexpected"],
        ["create", "--raw", "/expected", "-f", "-"],
    ],
)
def test_recovery_rejects_unexpected_kubectl_before_forwarding(tmp_path, unexpected):
    from subprocess import run

    from checkout_rehearsals.interception import Interception

    substitute = tmp_path / "native"
    marker = tmp_path / "forwarded"
    substitute.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\nPath({str(marker)!r}).touch()\n"
    )
    substitute.chmod(0o700)
    prefix = [
        "--kubeconfig",
        str(tmp_path / "writer"),
        "--context",
        "kind-canary",
        "--request-timeout=8s",
    ]
    target = SimpleNamespace(
        kubectl=str(substitute), context=prefix[3], kubeconfig=tmp_path / "observer"
    )
    fault = Interception(
        tmp_path / "fault",
        target,
        tmp_path / "writer",
        (["create", "--raw", "/expected", "-f", "-"], {}),
        mode="block",
    )
    result = run(
        [
            fault.directory / "kubectl",
            *prefix,
            *unexpected,
            "--cache-dir",
            tmp_path / "cache",
        ],
        input=b'{"different":"body"}',
        capture_output=True,
        timeout=2,
    )
    assert result.returncode != 0
    assert b"rejected an unexpected Kubernetes" in result.stderr
    assert not marker.exists()
    assert len(fault.records()) == 1
    assert fault.records()[0]["matched"] is False


def test_only_harness_can_interrupt_after_the_shim_holds_acknowledgement(tmp_path):
    import signal

    from checkout_rehearsals.interception import Interception
    from checkout_rehearsals.support import HandoffCLI

    create = ["create", "--raw", "/expected", "-f", "-"]
    writer = tmp_path / "writer"
    substitute = tmp_path / "native"
    substitute.write_text(
        f'#!{sys.executable}\nprint(\'{{"metadata":{{"uid":"server-uid"}}}}\')\n'
    )
    substitute.chmod(0o700)
    target = SimpleNamespace(
        kubectl=str(substitute), context="kind-canary", kubeconfig=tmp_path / "observer"
    )
    fault = Interception(
        tmp_path / "fault",
        target,
        writer,
        (create, {"kind": "Application"}),
        mode="lose",
    )
    (tmp_path / "handoff.py").write_text(
        "import subprocess\n"
        "args = "
        + repr(
            [
                "kubectl",
                "--kubeconfig",
                str(writer),
                "--context",
                "kind-canary",
                "--request-timeout=8s",
                *create,
                "--cache-dir",
                str(tmp_path / "cache"),
            ]
        )
        + "\n"
        'subprocess.run(args, input=b\'{"kind":"Application"}\', check=True)\n'
        "print('shipped acknowledgement')\n"
    )
    cli = HandoffCLI(tmp_path)
    with cli.start(cwd=tmp_path, intercept=fault) as process:
        record = fault.wait(process, accepted=True)
        assert record["acceptedUid"] == "server-uid"
        assert record["kubectlExit"] == 0
        assert process.poll() is None
        with pytest.raises(AssertionError, match="tracked live handoff"):
            HandoffCLI(tmp_path).interrupt(process)
        cli.interrupt(process)
        stdout, stderr = process.communicate(timeout=1)
    assert process.returncode == -signal.SIGKILL and not stdout and not stderr


@pytest.mark.parametrize(
    ("username", "authorization", "failure"),
    [
        ("other", {"allowed": False}, "unexpected Kubernetes denial probe actor"),
        ("checkout-v1", {"allowed": True}, "authorization did not deny"),
        (
            "checkout-v1",
            {"allowed": False, "evaluationError": "canary"},
            "authorization did not deny",
        ),
        ("checkout-v1", {}, "authorization did not deny"),
        ("checkout-v1", {"allowed": False}, None),
    ],
)
def test_rbac_evidence_binds_actor_and_exact_operation(
    username, authorization, failure
):
    from checkout_rehearsals.support import KubernetesRequests

    class Probe(KubernetesRequests):
        def request(self, method, route, media_type, data):
            assert (method, media_type) == ("POST", "application/json")
            if route == "/apis/authentication.k8s.io/v1/selfsubjectreviews":
                assert data["kind"] == "SelfSubjectReview"
                return 201, {
                    **data,
                    "status": {
                        "userInfo": {
                            "username": f"system:serviceaccount:argocd:{username}",
                            "uid": "actor-uid",
                        }
                    },
                }
            assert route == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
            assert data["kind"] == "SelfSubjectAccessReview"
            assert data["spec"]["resourceAttributes"] == {
                "verb": "patch",
                "group": "argoproj.io",
                "version": "v1alpha1",
                "resource": "applications",
                "namespace": "argocd",
                "name": "root",
            }
            return 201, {**data, "status": authorization}

    probe = Probe(None)
    if failure:
        with pytest.raises(AssertionError, match=failure) as error:
            probe.rbac_evidence("checkout-v1", "patch", name="root")
        assert "canary" not in str(error.value)
    else:
        assert probe.rbac_evidence("checkout-v1", "patch", name="root") == {
            "actor": "checkout-v1",
            "authorization": "denied",
        }
