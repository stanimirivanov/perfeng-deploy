"""Read the continuous API audit from the selected kind control plane."""

import json
import subprocess
import yaml


def events(target, tools):
    # The control-plane audit log is continuous and includes rejected requests.
    raw = subprocess.check_output(
        [
            tools.docker,
            "exec",
            target.node,
            "cat",
            "/var/log/perfeng-audit/audit.log",
        ],
        env=tools.docker_env,
        timeout=20,
    )
    return [json.loads(line) for line in raw.splitlines()]


def check_server(target, tools, *, profile, directory):
    pods = target.obj(
        "-n", "kube-system", "get", "pods", "-l", "component=kube-apiserver"
    )
    (pod,) = pods["items"]
    (api,) = pod["spec"]["containers"]
    assert "--audit-log-mode=blocking-strict" in api["command"]
    assert "--audit-policy-file=/etc/kubernetes/perfeng-audit.yaml" in api["command"]
    raw = subprocess.check_output(
        [
            tools.docker,
            "exec",
            target.node,
            "cat",
            "/etc/kubernetes/perfeng-audit.yaml",
        ],
        env=tools.docker_env,
        timeout=10,
    )
    assert yaml.safe_load(raw) == yaml.safe_load(profile.read_bytes())
    (status,) = pod["status"]["containerStatuses"]
    audit_file = directory / "audit.log"
    assert list(audit_file.parent.glob("audit*.log*")) == [audit_file]
    return status["containerID"], status["restartCount"], audit_file.stat().st_ino
