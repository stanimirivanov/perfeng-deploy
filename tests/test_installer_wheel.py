"""Exercise the first book section through the installed launcher outside the tree."""

import json
import os
from pathlib import Path
from copy import copy, deepcopy
import re
import shutil
import subprocess
import sys
from zipfile import ZipFile

import pytest
import yaml

from installer.cluster import CLIENT
from installer.laptop import (
    TRANSPORT,
    check_private_reader,
    exercise,
    enrolled,
    host_tools,
    check_vacancy,
    snapshots,
)
from installer.book import audit, STAGES, DISTRIBUTION
from installer.distribution import prepare, refusals
from installer.paste import BOUNDARIES, rejoin
from installer.journey import Journey, validate

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def distribution(tmp_path_factory):
    """Use CI's exact output or exercise the same build locally."""
    if "INSTALLER_DIST" in os.environ:
        return Path(os.environ["INSTALLER_DIST"])
    dist = tmp_path_factory.mktemp("installer")
    workflow = yaml.safe_load((ROOT / ".github/workflows/handoff.yml").read_text())
    (build,) = [
        step["run"]
        for step in workflow["jobs"]["installer"]["steps"]
        if step.get("id") == "installer"
    ]
    subprocess.run(
        ["bash", "-ec", build],
        cwd=ROOT,
        env={**os.environ, "INSTALLER_DIST": str(dist)},
        check=True,
        timeout=120,
    )
    return dist


@pytest.fixture
def case():
    return "installer"


@pytest.fixture
def installed(tmp_path, distribution, monkeypatch, case):
    """Install only the artifact and pinned runtime set using its own book."""
    dist = tmp_path / "verified"

    venv = tmp_path / "venv"
    home = tmp_path / "home"
    home.mkdir()
    session = tmp_path / "c01"
    session.mkdir(mode=0o700)
    journey = Journey(distribution, session)
    env = {
        "HOME": str(home),
        "PATH": os.environ["PATH"],
        "LANG": "C.UTF-8",
        "UV_OFFLINE": "1",
        "UV_NO_CONFIG": "1",
        "INSTALL_ENV": str(venv),
        "INSTALLER_FILES": str(dist),
        "CHECKOUT_SESSION": str(session),
        "UV_CACHE_DIR": os.environ.get("UV_CACHE_DIR", str(Path.home() / ".cache/uv")),
    }
    approve = prepare(distribution, tmp_path, env)
    with enrolled(
        session,
        monkeypatch,
        env,
        case if case in ("forged", "installer") else "real",
        installer=approve,
    ) as registry:
        if case == "installer":
            refusals(tmp_path, env)
        journey.dist = dist
        receipt = exercise(DISTRIBUTION, tmp_path, env, journey=journey)
        result = json.loads(receipt)
        assert result["approvalCommit"] == registry[1].approval_commit
        assert result["descriptor"] == env["DESCRIPTOR_DIGEST"]
        repeat = env | {"INSTALLER_FILES": str(tmp_path / "repeat")}
        assert exercise(DISTRIBUTION, tmp_path, repeat) == receipt
        if case == "installer":
            check_overwrite_refusal(tmp_path, env, dist)
        assert not registry[2]
        setup, commands = checked_commands(dist)
        install_examples(tmp_path, env, setup, commands, journey)
        yield session, env, commands, journey, registry


def check_overwrite_refusal(tmp_path, env, dist):
    assert dist.stat().st_mode & 0o777 == 0o700
    archive = Path(env["INSTALLER_ARCHIVE"])
    expected = {p.name: p.read_bytes() for p in archive.iterdir()}
    assert len(expected) == 5
    exercise(DISTRIBUTION, tmp_path, env, refused="installer verification refused")
    assert {p.name: p.read_bytes() for p in dist.iterdir()} == expected


def install_examples(tmp_path, env, setup, commands, journey):
    venv = Path(env["INSTALL_ENV"])
    for line in setup.splitlines():
        exercise(line, tmp_path, env, journey=journey)
    python = venv / "bin/python"
    site = subprocess.check_output(
        [
            python,
            "-I",
            "-c",
            "import handoff, importlib.util, pathlib, sysconfig; "
            "site = pathlib.Path(sysconfig.get_path('purelib')); "
            "assert pathlib.Path(handoff.__file__).is_relative_to(site); "
            "assert not importlib.util.find_spec('qualification.e3'); "
            "assert not importlib.util.find_spec('qualification.review'); "
            "assert not importlib.util.find_spec('tuf'); "
            "assert not importlib.util.find_spec('securesystemslib'); "
            "assert not importlib.util.find_spec('approvals'); "
            "assert not importlib.util.find_spec('pytest'); print(site)",
        ],
        cwd=tmp_path,
        env=env,
        text=True,
    )
    check_private_reader(python, tmp_path, env)
    site = Path(site.strip())
    assert (site / "handoff/registry/checkout-packages.json").read_bytes() == (
        ROOT / "qualification/checkout-packages.json"
    ).read_bytes()
    shutil.copyfile(ROOT / "tests/acquisition_wire.py", site / "acquisition_wire.py")
    (site / "sitecustomize.py").write_text(TRANSPORT + CLIENT)
    controls = tmp_path / "controls"
    controls.mkdir(mode=0o700)
    empty = env | {"CHECKOUT_SESSION": str(controls)}
    exercise(
        commands["stage-inputs"],
        tmp_path,
        {**empty, "INPUT_STAGE": "foundations"},
        refused="private session access",
    )
    for stage in ("root", "sync", "database", "foundations", "preparation", "ledger"):
        for operation in STAGES[stage]:
            exercise(
                commands[operation], tmp_path, empty, refused="private session access"
            )
    for operation in STAGES["report"]:
        exercise(commands[operation], tmp_path, empty, refused="Run intent unavailable")


@pytest.mark.integration
def test_clean_wheel_book(installed, tmp_path, record_property):
    """Prove the installed producer's result is consumed by fresh preflight."""
    run_journey(installed, tmp_path, record_property)


@pytest.mark.integration
def test_repeat_clean_wheel_book(installed, tmp_path, record_property):
    """Repeat in a new empty home, venv and session."""
    run_journey(installed, tmp_path, record_property)


@pytest.mark.integration
@pytest.mark.parametrize("fault", ["missing", "altered"])
def test_broken_readiness_handoff(
    installed, tmp_path, monkeypatch, record_property, fault
):
    """Interrupt the handoff immediately after the third foundation process exits."""
    from installer import delivery

    session, _, _, journey, _ = installed
    observe, advance = Journey.observe, delivery.advance
    path = session / "foundations/readiness.json"
    verified = []
    services = []
    retained = []

    def capture(api, *args):
        services.append(api)
        return advance(api, *args)

    def interrupt(current, *args):
        observe(current, *args)
        if current.steps[-1] == "sync-seaweedfs":
            retained.append(readiness_attempts(path))
            if fault == "missing":
                path.unlink()
            else:
                path.write_bytes(path.read_bytes() + b" ")

    def record(key, value):
        if key == "verified":
            verified.append(value)
            record_property(key, value)

    monkeypatch.setattr(Journey, "observe", interrupt)
    monkeypatch.setattr(delivery, "advance", capture)
    with pytest.raises(AssertionError, match="original readiness checkpoint"):
        run_journey(installed, tmp_path, record)
    (api,) = services
    (original_attempts,) = retained
    assert len(original_attempts) == 2 and readiness_attempts(path) == original_attempts
    record_readiness_stop(api, journey, verified, original_attempts, record_property)


def readiness_attempts(path):
    return {
        p.name: (p.read_bytes(), p.stat().st_ino, p.stat().st_ctime_ns)
        for p in path.parent.glob("*.attempt")
    }


def record_readiness_stop(api, journey, verified, original_attempts, record_property):
    assert journey.steps[-1] == "sync-seaweedfs"
    assert verified[-1] == "stage-inputs"
    assert len(api.syncs) == len(api.states) == 2 and api.sql_reads == 1
    assert api.seal_attempts == api.patches == ["e3-server-dispatch"]
    assert not api.posts and not api.jobs and not api.audit and not api.verifications
    assert not api.resources.posts and not api.role_logins
    for step in journey.steps:
        record_property("invocation", step)
    for key, value in dict(
        revision=os.environ.get("GITHUB_SHA", "local"),
        last_verified=verified[-1],
        last_invocation=journey.steps[-1],
        attempts_retained=len(original_attempts),
        sync_patches=len(api.syncs),
        controller_effects=len(api.states),
        roles_attempts=api.seal_attempts.count("database-roles-dispatch"),
        roles_seals=api.patches.count("database-roles-dispatch"),
        roles_posts=len(api.posts),
        job_witnesses=len(api.audit),
        owner_posts=len(api.resources.posts),
        sql_reads=api.sql_reads,
        recovery_calls=len(journey.steps[journey.steps.index("sync-seaweedfs") + 1 :]),
    ).items():
        record_property(key, value)


def verify_reader(commands, tmp_path, env, journey, record_property):
    from installer.reader import registry_fixture, IMAGE

    with registry_fixture(tmp_path, "ok") as (port, cert, requests):
        reader_env = env | {"FIXTURE_PORT": str(port), "FIXTURE_CA": str(cert)}
        result = json.loads(
            exercise(commands["image-reader"], tmp_path, reader_env, journey=journey)
        )
        assert (
            result["image"] == IMAGE
            and result["descriptor"] == env["DESCRIPTOR_DIGEST"]
        )
        assert len(requests) == 3
        record_property("reader_gets", len(requests))
    record_property("verified", "image-reader")
    exercise(commands["cold-worker"], tmp_path, env, refused="registered observer")
    exercise(
        commands["workload-access"],
        tmp_path,
        env | {"WORKLOAD_WRITER": str(tmp_path / "absent")},
        refused="registered observer",
    )


@pytest.mark.integration
@pytest.mark.parametrize("pace", ["delayed", "expired", "failed", "drift"])
def test_foundation_convergence(installed, tmp_path, record_property, pace):
    run_journey(installed, tmp_path, record_property, pace)


def start_journey(installed, tmp_path, record_property):
    session, env, commands, journey, registry = installed
    acquire = commands["acquire-approved"]
    preflight = commands["vacancy"]
    assert list(session.iterdir()) == [session / "enrollment"]
    record_property("revision", os.environ.get("GITHUB_SHA", "local"))
    record_property("verified", "setup")
    enrollment, approval, methods = registry
    retained = session / "anonymous"
    assert not retained.exists()
    files = acquire_twice(acquire, tmp_path, env, journey, approval)
    record_property("verified", "receipt reopened")
    initial_reads = len(methods)
    host_tools(tmp_path, env)
    exercise(preflight, tmp_path, env, refused="reader enrollment")
    reader = enrollment / "control-plane-image-reader"
    reader.touch(mode=0o600)
    reader.write_text(json.dumps(dict(username="actor", token="job-canary")))
    check_receipt_loss(preflight, tmp_path, env, journey)
    check_vacancy(preflight, tmp_path, env, journey)
    record_property("verified", "vacancy")
    verify_reader(commands, tmp_path, env, journey, record_property)
    assert len(methods) == initial_reads
    return files


def run_journey(installed, tmp_path, record_property, pace="immediate"):
    from installer.infrastructure import reconcile

    session, env, commands, journey, registry = installed
    files = start_journey(installed, tmp_path, record_property)
    retained = session / "anonymous"
    acquire = commands["acquire-approved"]
    preflight = commands["vacancy"]
    methods = registry[-1]

    reconcile(installed, tmp_path, record_property, pace)
    assert snapshots(retained) == files
    if pace != "immediate":
        return
    journey.record(record_property, env, methods)
    record_property("adapter", "acquire-approved")
    exercise(acquire + " --resume-attempt 1", tmp_path, env, refused="invalid command")
    exercise(preflight + " --drop-ack", tmp_path, env, refused="invalid command")
    record_property("receipt_loss", "refused")


@pytest.mark.integration
@pytest.mark.parametrize(
    ("case", "diagnostic"),
    [
        ("missing-policy", "signed policy unavailable"),
        ("expired-policy", "[policy-freshness]"),
        ("unavailable-verifier", "restore the enrolled Cosign"),
        ("forged", "provenance verification failed"),
    ],
)
def test_clean_wheel_refuses_without_receipt(
    installed, tmp_path, monkeypatch, case, diagnostic
):
    """Refuse before committing any output when signed acquisition cannot finish."""
    session, env, commands, _, (enrollment, _, _) = installed
    if case == "missing-policy":
        (enrollment / "policy.dsse.json").unlink()
    if case == "expired-policy":
        shutil.copyfile(
            enrollment / "expired-policy.dsse.json", enrollment / "policy.dsse.json"
        )
    if case == "unavailable-verifier":
        (enrollment / "cosign-linux-amd64").unlink()
    exercise(commands["acquire-approved"], tmp_path, env, refused=diagnostic)
    assert sorted(path.name for path in session.iterdir()) == ["enrollment"]


def check_writer_excluded(route, capsys):
    """Help must reject the route itself, independent of missing flags or evidence."""
    from handoff.cli import main
    from handoff.installer import main as install
    from qualification import run_acquisition

    assert run_acquisition([route]) == 2
    assert "{probe,readback}" in capsys.readouterr().err

    for command in (main, install):
        assert command([route, "--help"]) == 1
        result = capsys.readouterr()
        assert "invalid command arguments" in result.err and not result.out
    if installed_root := os.environ.get("PERFENG_BOUNDARY_WHEEL"):
        result = subprocess.run(
            [sys.executable, "-P", "-m", "qualification.e3", route, "--help"],
            cwd=installed_root,
            env={"PYTHONPATH": installed_root},
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.returncode == 1 and not result.stdout
        assert result.stderr.strip().endswith("No module named qualification.e3")


def test_foundation_writer_excluded(capsys):
    for route in ("foundation-sync", "workload-sync", "upgrade-console"):
        check_writer_excluded(route, capsys)


def test_shared_recovery_excluded(capsys):
    check_writer_excluded("resume-storage", capsys)


def test_storage_writer_excluded(capsys):
    check_writer_excluded("create", capsys)


def test_run_writer_excluded(capsys):
    check_writer_excluded("submit-run", capsys)


def checked_commands(dist):
    assert os.environ.get("PERFENG_TEST_COSIGN"), (
        "stage the pinned Cosign for the installed test"
    )
    assert (dist / "installer-runbook.md").read_bytes() == (
        ROOT / "docs/installer-runbook.md"
    ).read_bytes()
    (wheel,) = dist.glob("*.whl")
    with ZipFile(wheel) as archive:
        assert {
            name
            for name in archive.namelist()
            if name.startswith("handoff/") and name.endswith(".py")
        } == {
            path.relative_to(ROOT / "src").as_posix()
            for path in (ROOT / "src/handoff").rglob("*.py")
        }
        assert (
            archive.read("handoff/registry/checkout-packages.json")
            == (ROOT / "qualification/checkout-packages.json").read_bytes()
        )
        assert not any(
            name.startswith(("qualification/e3/", "qualification/review/"))
            for name in archive.namelist()
        )
    return printed_commands((dist / "installer-runbook.md").read_text())


def printed_commands(book):
    """Read each copyable block intact before invoking the installed parser."""
    verification, setup, *actions = re.findall(r"```sh\n(.*?)\n```", book, re.S)
    assert verification == DISTRIBUTION
    assert len(setup.splitlines()) == 3
    assert all("\n" not in action for action in actions), "joined installer commands"
    routes, _ = audit(book)
    return setup, {
        route.operation: action for route, action in zip(routes, actions, strict=True)
    }


@pytest.mark.integration
@pytest.mark.parametrize("before,after", BOUNDARIES)
def test_wheel_refuses_joined_commands(distribution, before, after):
    """Stop before running any example from an unsafe copy of the shipped book."""
    book = (distribution / "installer-runbook.md").read_text()
    with pytest.raises(AssertionError, match="joined installer commands"):
        printed_commands(rejoin(book, before, after))


def acquire_twice(acquire, tmp_path, env, journey, approval):
    retained = journey.session / "anonymous"
    receipt = {"descriptor": approval.descriptor, "bundle": approval.bundle}
    assert json.loads(exercise(acquire, tmp_path, env, journey=journey)) == receipt
    assert json.loads((retained / "receipt.json").read_bytes()) == receipt
    assert (
        retained / "approval-membership.json"
    ).read_bytes() == approval.membership_bytes
    assert (retained / "layout/descriptor.json").read_bytes() == (
        journey.session / "enrollment" / "layout/descriptor.json"
    ).read_bytes()
    files = snapshots(retained)
    env["FIXTURE_PORT"] = "0"
    assert json.loads(exercise(acquire, tmp_path, env, journey=journey)) == receipt
    return files


def check_receipt_loss(preflight, tmp_path, env, journey):
    """Withhold only the original receipt before its consumer, then restore it."""
    receipt = journey.session / "anonymous/receipt.json"
    held = receipt.rename(tmp_path / "withheld")
    interrupted = deepcopy(journey)
    try:
        exercise(
            preflight,
            tmp_path,
            env,
            refused="restore the approved receipt",
            journey=interrupted,
        )
        assert interrupted.steps[-1] == "vacancy:refused"
        with pytest.raises(ValueError, match="sequence"):
            validate(interrupted.steps)
    finally:
        held.rename(receipt)


def test_shipped_routes(capsys):
    """Review new command alternatives, including aliases and wheel scripts."""
    from importlib.metadata import distribution
    from handoff.cli import main
    from handoff.installer import main as install
    from qualification import run_acquisition

    from handoff.distribution import main as acquire_installer

    package = distribution("perfeng-handoff")
    if os.environ.get("PERFENG_BOUNDARY_WHEEL"):
        assert {str(p) for p in package.files if p.name == "__main__.py"} == {
            "handoff/__main__.py",
            "qualification/__main__.py",
        }
    with pytest.raises(SystemExit) as result:
        acquire_installer(["--help"])
    assert result.value.code == 0
    assert "session descriptor source destination" in " ".join(
        capsys.readouterr().out.split()
    )
    assert {(p.group, p.name, p.value) for p in package.entry_points} == {
        ("console_scripts", "perfeng-install", "handoff.installer:main")
    }
    for command, expected in (
        (
            main,
            """publish verify compare preview-root create-root preview-root-sync sync-root
            database-roles keycloak-database migration policy-publication verify-stage
            resolve-approval verify-handoff acquire-approved prepare-approval
            provenance-predicate acquire-stream check-staged""",
        ),
        (
            install,
            """acquire-approved preflight compare-project preview-root create-root
            preview-root-sync sync-root deliver-postgres-tls deliver-postgres-password
            deliver-seaweedfs sync-postgres sync-seaweedfs database-roles keycloak-database
            preview-migration observe-migration run-status verify-original""",
        ),
    ):
        with pytest.raises(SystemExit) as result:
            command(["--help"])
        assert result.value.code == 0
        choices = re.search(r"\{([^{}]+)\}", capsys.readouterr().out)
        assert choices and set(choices[1].split(",")) == set(expected.split())
    assert run_acquisition(["--help"]) == 0
    assert capsys.readouterr().out.strip().endswith("{probe,readback}")


@pytest.mark.integration
@pytest.mark.parametrize("case", ["missing-member"])
def test_missing_migration_stops_reader(installed, tmp_path):
    session, env, commands, journey, (_, approval, methods) = installed
    files = acquire_twice(
        commands["acquire-approved"], tmp_path, env, journey, approval
    )
    count = len(methods)
    exercise(
        commands["image-reader"],
        tmp_path,
        env,
        refused="expected exactly one retained migration member",
    )
    assert len(methods) == count and snapshots(session / "anonymous") == files
    assert not (session / "image-reader.json").exists()


@pytest.mark.integration
@pytest.mark.parametrize("fault", ["swapped", "repeated"])
def test_roles_login_refusal(installed, tmp_path, record_property, monkeypatch, fault):
    """Disturb the simulated SQL endpoint after the original Job has been read."""
    from installer import services
    from installer.infrastructure import reconcile

    verify = services.verify_login

    def disturb(w, env):
        if env["PGUSER"] == "postgres":
            return verify(w, env)
        if fault == "repeated":
            env["PGUSER"] = "perfeng_migration"
            return verify(w, env)
        # Only the simulated SQL consumer sees the swap. Preserve the API record.
        view = copy(w)
        view.jobs = deepcopy(w.jobs)
        (job,) = view.jobs.values()
        variables = job["spec"]["template"]["spec"]["containers"][0]["env"]
        by_name = {v["name"]: v for v in variables}
        migration = by_name["MIGRATION_PASSWORD"]
        runtime = by_name["RUNTIME_PASSWORD"]
        migration["valueFrom"], runtime["valueFrom"] = (
            runtime["valueFrom"],
            migration["valueFrom"],
        )
        return verify(view, env)

    monkeypatch.setattr(services, "verify_login", disturb)
    monkeypatch.setattr(services.Services, "login_fault", fault)
    start_journey(installed, tmp_path, record_property)
    reconcile(installed, tmp_path, record_property, "immediate")
    assert installed[3].steps[-3:] == ["database-roles:refused"] * 2 + [
        "keycloak-database:refused"
    ]


@pytest.mark.integration
@pytest.mark.parametrize("fault", ["encoding", "exit"])
def test_foundation_sql_readback(
    installed, tmp_path, monkeypatch, record_property, fault
):
    """Fault the SQL observation after both original Application PATCHes complete."""
    from installer import infrastructure
    from installer.foundation_sql import Readback, ReadbackComplete

    control = Readback(installed, fault, record_property)
    control.install(monkeypatch)
    start_journey(installed, tmp_path, record_property)
    with pytest.raises(ReadbackComplete):
        infrastructure.reconcile(installed, tmp_path, record_property, "immediate")
    assert installed[3].steps[-3:] == [
        "deliver-seaweedfs",
        "sync-postgres",
        "sync-seaweedfs:refused",
    ]


@pytest.mark.integration
@pytest.mark.parametrize("step", ["e3-server", "database-roles"])
def test_empty_claim_patch(installed, tmp_path, monkeypatch, record_property, step):
    """Replace only the selected writer's PATCH at the recording boundary."""
    from installer.services import Services

    request = Services.request
    name = step + "-dispatch"
    attempts = []
    posts = []
    verified = []

    def intercept(api, args, data, env):
        if args[8:11] == ["patch", "configmap", name]:
            attempts.append((api, deepcopy(api.claims), deepcopy(api.secrets)))
            args[args.index("-p") + 1] = "[]"
        if attempts and "--data-binary" in args:
            posts.append(args[-1])
        return request(api, args, data, env)

    def record(key, value):
        if key == "verified":
            verified.append(value)

    monkeypatch.setattr(Services, "request", intercept)
    with pytest.raises(AssertionError, match="claim not acknowledged"):
        run_journey(installed, tmp_path, record)
    ((api, claims, secrets),) = attempts
    prior = [] if step == "e3-server" else ["e3-server-dispatch"]
    assert api.seal_attempts == [*prior, name] and api.patches == prior
    assert api.claims == claims and api.secrets == secrets
    assert not posts and not api.jobs and not api.audit and not api.verifications
    assert not (api.session / "evidence/database-roles.audit.jwt").exists()
    assert verified[-1] == ("stage-inputs" if not prior else "roles approval")
    for key, value in dict(
        revision=os.environ.get("GITHUB_SHA", "local"),
        attempts=api.seal_attempts.count(name),
        seals=api.patches.count(name),
        posts=len(posts),
        witnesses=len(api.audit),
        verifications=len(api.verifications),
        last_verified=verified[-1],
    ).items():
        record_property(key, value)


class Denied(Exception):
    pass


def expect_storage_denial(installed):
    def check_delivery(command, *args, **kwargs):
        if command != installed[2]["deliver-seaweedfs"]:
            return exercise(command, *args, **kwargs)
        kwargs["refused"] = "create unacknowledged; use read-only recovery"
        exercise(command, *args, **kwargs)
        raise Denied

    return check_delivery


@pytest.mark.integration
def test_storage_denial(installed, tmp_path, monkeypatch, record_property):
    """Strip only the authorization header after the original seal."""
    from activation.stage import SERVER
    from installer import infrastructure
    from installer.services import Services, STORAGE

    request = Services.request
    attempts = []
    verified = []

    def intercept(api, args, data, env):
        if "--data-binary" in args and args[-1].endswith("/secrets"):
            attempts.append((api, deepcopy(api.claims), deepcopy(api.secrets)))
            index = args.index("--header")
            del args[index : index + 2]
        return request(api, args, data, env)

    def record(key, value):
        if key == "verified":
            verified.append(value)

    monkeypatch.setattr(Services, "request", intercept)
    monkeypatch.setattr(infrastructure, "exercise", expect_storage_denial(installed))
    with pytest.raises(Denied):
        run_journey(installed, tmp_path, record)
    ((api, claims, secrets),) = attempts
    assert api.seal_attempts == api.patches == [STORAGE]
    assert claims[STORAGE]["immutable"] is True
    assert api.claims == claims and api.secrets == secrets and len(secrets) == 2
    assert api.storage_posts == api.storage_denials == 1
    assert SERVER not in api.secrets and SERVER not in api.api.objects
    assert not api.syncs and not api.posts and not api.audit
    assert verified[-1] == "stage-inputs"
    assert installed[3].steps[-1] == "deliver-seaweedfs:refused"
    for key, value in dict(
        revision=os.environ.get("GITHUB_SHA", "local"),
        attempts=len(api.seal_attempts),
        seals=len(api.patches),
        posts=api.storage_posts,
        denied=api.storage_denials,
        creates=api.creates.count(SERVER),
        syncs=len(api.syncs),
        jobs=len(api.posts),
        last_verified=verified[-1],
    ).items():
        record_property(key, value)
