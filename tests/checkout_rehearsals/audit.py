"""Read the continuous API audit from the selected kind control plane."""

import json
import subprocess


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
