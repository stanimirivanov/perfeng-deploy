"""Retained migration client checks."""

import json
import os
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

from activation.stage import (
    enroll_keys,
    install_claim,
)
from cryptography.hazmat.primitives.asymmetric import ec
from migration_wire import (
    SQL,
    VERSION,
)

START_CLI = """
from importlib import resources
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic, sleep

from handoff.cli import main

enrollment = Path(sys.argv[sys.argv.index("--checkout-enrollment") + 1])
files = resources.files
resources.files = lambda module: (
    enrollment / "packages" if module == "handoff.registry" else files(module)
)
run = subprocess.run
def pause_at(gate, ready):
    pause = Path(gate)
    (pause / ready).touch()
    deadline = monotonic() + 15
    while not (pause / "decision").exists():
        if monotonic() > deadline:
            raise RuntimeError("timed out waiting for test decision")
        sleep(0.01)
    if (pause / "stop").exists():
        raise SystemExit(75)

def observe(args, **kw):
    if args[0] == os.environ["PERFENG_TEST_COSIGN"]:
        assert args[1:3] == ["verify-blob-attestation", "--offline"]
        return subprocess.CompletedProcess(args, 0)
    gate = os.environ.get("PERFENG_TEST_BEFORE_CREATE")
    if gate and args[0] == "/usr/bin/curl" and args[-1].endswith("/jobs"):
        pause_at(gate, "ready-to-send")
    result = run(args, **kw)
    gate = os.environ.get("PERFENG_TEST_AFTER_WRITER_REVIEW")
    if gate and args[0] == "/usr/bin/curl" and args[-1].endswith("/selfsubjectreviews"):
        assert result.returncode == 0 and result.stdout.splitlines()[-1:] == [b"201"]
        pause_at(gate, "identity-review-complete")
    return result
subprocess.run = observe
if "PERFENG_TEST_MIGRATION_RECORDER" in os.environ:
    from migration_dispatch_model import run as run_model

    raise SystemExit(run_model(
        main,
        sys.argv[1:],
        os.environ["PERFENG_TEST_MIGRATION_RECORDER"],
        os.environ["PERFENG_TEST_MIGRATION_CA_SHA256"],
    ))
raise SystemExit(main(sys.argv[1:]))
"""


CHECKSUM = sha256(SQL.encode()).hexdigest()


LEDGER = [{"version": VERSION, "sha256": CHECKSUM}]


def run_cli(
    directory,
    command,
    *,
    before_create=None,
    after_writer_review=None,
    recording_model=False,
):
    assert not list(directory.iterdir())
    env = {
        key: os.environ[key]
        for key in (
            "PATH",
            "PERFENG_TEST_COSIGN",
            "PYTHONPATH",
            "TMPDIR",
            "COVERAGE_PROCESS_CONFIG",
            "COVERAGE_FILE",
        )
        if key in os.environ
    }
    if recording_model:
        env["PYTHONPATH"] = os.pathsep.join(
            part
            for part in (str(Path(__file__).parents[1]), env.get("PYTHONPATH"))
            if part
        )
        for key in (
            "PERFENG_TEST_MIGRATION_RECORDER",
            "PERFENG_TEST_MIGRATION_CA_SHA256",
        ):
            env[key] = os.environ[key]
    if before_create is not None:
        env["PERFENG_TEST_BEFORE_CREATE"] = str(before_create)
    if after_writer_review is not None:
        env["PERFENG_TEST_AFTER_WRITER_REVIEW"] = str(after_writer_review)
    return subprocess.run(
        [sys.executable, "-c", START_CLI, *command],
        capture_output=True,
        text=True,
        cwd=directory,
        env=env,
        timeout=30,
        check=False,
    )


def run_candidate_cli(
    directory,
    command,
    *,
    before_create=None,
    after_writer_review=None,
):
    return run_cli(
        directory,
        command,
        before_create=before_create,
        after_writer_review=after_writer_review,
        recording_model=True,
    )


def parse_report(result):
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def writer_config(target_path):
    reader = target_path.parent / "kubeconfig"
    config = json.loads(reader.read_bytes())
    config["users"][0]["user"]["token"] = "writer-token"
    path = reader.with_name("writer")
    path.write_text(json.dumps(config))
    return path


def approved_stage(directory, distinct, command):
    result = run_cli(distinct, ["verify-stage", *command, "--stage", "preparation"])
    assert result.returncode == 1, result.stderr
    rows = json.loads(result.stdout)["rows"]
    keys = {}
    owners = []
    for row in rows:
        if "evidenceJWT" in row:
            role = row["requirement"]["role"]
            if role not in keys:
                keys[role] = ec.generate_private_key(ec.SECP256R1())
                owners.append((row, keys[role]))
            install_claim(directory, row, keys[role])
    enroll_keys(directory, owners)
    return keys["Database"]


def replace_migration_kubeconfig(config, cluster, *, token=None):
    updated = json.loads(config.read_bytes())
    original_ca = Path(updated["clusters"][0]["cluster"]["certificate-authority"])
    original_ca.write_bytes(Path(cluster["certificate-authority"]).read_bytes())
    updated["clusters"][0]["cluster"] = cluster
    if token is not None:
        updated["users"][0]["user"]["token"] = token
    swap = config.with_name("new-kubeconfig")
    swap.write_text(json.dumps(updated))
    swap.replace(config)


def assert_stopped_before_create(api, fresh, replay):
    assert not api.requests and not api.accepted and api.effects() == 0
    api.calls.clear()
    result = run_candidate_cli(fresh, replay)
    assert result.returncode == 1 and "fence unavailable" in result.stderr
    assert all(method == "GET" for method, _ in api.calls)
    assert not api.requests and not api.accepted and api.effects() == 0


def recovery_command(command, evidence):
    path = command.index("--authorization") + 1
    grant = Path(command[path]).with_name("observation-authorization")
    return [*command[:path], str(grant), *command[path + 1 :], "--recover", evidence]


def separate_command(tmp_path, args):
    root = tmp_path / "other-installation"
    root.mkdir()
    for name in (
        "layout",
        "enrollment.json",
        "packages",
        "policy.dsse.json",
        "approval.dsse.json",
        "approval-membership.json",
        "receipt.json",
        "trusted-root.json",
        "cosign-linux-amd64",
        "stage-owner-jwks.json",
        "migration-destination.json",
        "authorization",
        "observation-authorization",
        "writer",
        "kubeconfig",
        "evidence",
    ):
        source, target = tmp_path / name, root / name
        if source.is_dir():
            shutil.copytree(source, target)
        else:
            shutil.copy2(source, target, follow_symlinks=False)
    for name in ("kubeconfig", "writer"):
        path = root / name
        config = json.loads(path.read_bytes())
        cluster = config["clusters"][0]["cluster"]
        copy = root / "trusted-ca.pem"
        shutil.copyfile(cluster["certificate-authority"], copy)
        cluster["certificate-authority"] = str(copy)
        path.write_text(json.dumps(config))
    registration = json.loads((tmp_path / "target.json").read_bytes())
    registration["kubeconfig"] = str(root / "kubeconfig")
    (root / "target.json").write_text(json.dumps(registration))
    command = [
        str(root) + arg[len(str(tmp_path)) :] if arg.startswith(str(tmp_path)) else arg
        for arg in args
    ]
    pwd = root / "empty"
    pwd.mkdir()
    return pwd, command
