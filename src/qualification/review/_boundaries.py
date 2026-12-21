"""Prove proposal exclusions against a wheel from the reviewed Git object."""

import io
import json
import os
from pathlib import Path
import subprocess  # noqa: S404 -- build and exercise the isolated wheel
import sys
import tarfile
import tempfile
from zipfile import ZipFile
from handoff.errors import Refused
from ._inventory import Rows


def tool_environment() -> dict[str, str]:
    """Pass only tool discovery and the staged dependency cache to child processes."""
    return {
        key: os.environ[key]
        for key in ("PATH", "HOME", "UV_CACHE_DIR", "UV_OFFLINE", "LANG")
        if key in os.environ
    }


type Checks = dict[str, tuple[tuple[str, ...], str, *tuple[str, ...]]]
# Each entry lists checkout-only files and one or more regressions to run against the wheel.
MIGRATION_FIXTURES = (
    "migration_wire.py",
    "test_connection.py",
    "test_submission.py",
    "test_recovery.py",
    "test_session.py",
    "test_attribution.py",
)
POLICY_FIXTURES = (
    "_policy_publication.py",
    "policy_publication_lab.py",
    "policy_publication_s3.py",
    "_policy_s3.py",
    "policy_publication_wire.py",
    "test_policy_publication.py",
)
# Only these installed observations establish the claim for each excluded route.
# The separate package and command checks cannot stand in for them.
OBSERVATIONS = {
    "checkout-ci-gateway": "tests/runs/test_installed.py::test_receipt_handoff[run_release]",
    "checkout-workload-sync-dispatch": "tests/test_install_preflight.py::test_named_permissions[ok-access_release]",
    "storage-writer-tenure": "tests/inputs/test_foundations.py::test_resume[deliver-seaweedfs-selection]",
}
ROUTES = "tests/test_installer_wheel.py::test_shipped_routes"
PROPOSAL_BOUNDARIES: Checks = {
    "checkout-ci-gateway": (
        ("qualification/e3/",),
        "tests/test_installer_wheel.py::test_run_writer_excluded",
        ROUTES,
        OBSERVATIONS["checkout-ci-gateway"],
    ),
    "checkout-workload-sync-dispatch": (
        ("qualification/e3/",),
        "tests/test_installer_wheel.py::test_foundation_writer_excluded",
        ROUTES,
        OBSERVATIONS["checkout-workload-sync-dispatch"],
        "tests/inputs/test_foundations.py::test_resume[sync-postgres-selection]",
        "tests/inputs/test_foundations.py::test_resume[sync-seaweedfs-selection]",
    ),
    "storage-writer-tenure": (
        ("qualification/e3/",),
        "tests/test_installer_wheel.py::test_shared_recovery_excluded",
        ROUTES,
        OBSERVATIONS["storage-writer-tenure"],
    ),
    "preparation-migration-dispatch-hold": (
        ("migration_dispatch_model.py", *MIGRATION_FIXTURES),
        "tests/migration/test_submission.py::test_installed_migration_refuses_submit_without_api_calls",
        "tests/migration/test_recovery.py::test_absent_job_after_lost_create_ack_holds_in_fresh_process",
        "tests/migration/test_recovery.py::test_accepted_job_disappears_after_lost_reply",
        "tests/migration/test_connection.py::test_installed_migration_refuses_reader_impersonation_before_api",
        "tests/migration/test_connection.py::test_recorded_migration_post_keeps_verified_binding_after_retarget",
        "tests/migration/test_connection.py::test_recorded_migration_keeps_binding_after_claim",
    ),
    "preparation-migration-effect-attribution": (
        (
            "migration_ledger_model.py",
            "migration_guard.py",
            "migration_capture.py",
            "test_migration_guard.py",
            "test_readback.py",
            "test_producer.py",
            "qualification/e3/",
            *MIGRATION_FIXTURES,
        ),
        "tests/migration/test_recovery.py::test_lost_create_ack_recovers_original_job_and_sql_effect",
        "tests/migration/test_session.py::test_installed_checkpoint",
        "tests/migration/test_attribution.py::test_recorded_migration_holds_when_original_job_was_a_noop",
        "tests/migration/test_attribution.py::test_recorded_migration_requires_original_attempt_and_row_transaction",
    ),
    "preparation-baseline-policy-write-gate": (
        POLICY_FIXTURES,
        "tests/test_policy_publication.py::test_installed_policy_publication_holds_write",
    ),
    "preparation-baseline-policy-recovery-verdict": (
        POLICY_FIXTURES,
        "tests/test_policy_publication.py::test_installed_policy_publication_holds_checkpoint",
    ),
}


def check_proposal_boundaries(rows: Rows, head: str) -> None:
    checks = {}
    for row in rows.values():
        if row.scope == "proposal-only":
            name = row.id
            if name not in PROPOSAL_BOUNDARIES:
                raise Refused(f"{name} needs a registered installed boundary check")
            checks[name] = PROPOSAL_BOUNDARIES[name]
    if not checks:
        return
    with tempfile.TemporaryDirectory(prefix="perfeng-proposal-") as temp:
        scratch = Path(temp)
        tree = scratch / "source"
        snapshot = subprocess.run(  # noqa: S603 -- fixed tools and arguments
            ["git", "archive", head],  # noqa: S607 -- staged tool
            env=tool_environment(),
            capture_output=True,
            timeout=30,
            check=True,
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(snapshot)) as archive:
            archive.extractall(tree, filter="data")
        installed = build_proposal_wheel(tree, scratch, checks)
        for name in checks.keys() & OBSERVATIONS.keys():
            _, *cases = checks[name]
            if not set(cases).issubset(rows[name].conformance.split(" | ")):
                raise Refused(
                    f"{name} missing registered installed evidence in inventory"
                )
        # Keep the existing timeout per independent proposal. The three
        # command exclusions share one route inventory and run together.
        adjacent: Checks = {}
        for name, check in checks.items():
            if name in OBSERVATIONS:
                adjacent[name] = check
            else:
                run_installed_boundaries(tree, installed, {name: check})
        if adjacent:
            run_installed_boundaries(tree, installed, adjacent)


def check_wheel(wheel: Path, checks: Checks) -> None:
    with ZipFile(wheel) as package:
        paths = package.namelist()
        if any(path.startswith("qualification/review/") for path in paths):
            raise Refused("contributor review tooling is in the shipped wheel")
        shipped = {Path(path).name for path in paths}
        for name, (offline_files, *_) in checks.items():
            if shipped.intersection(offline_files) or any(
                path.startswith(prefix)
                for prefix in offline_files
                if prefix.endswith("/")
                for path in paths
            ):
                raise Refused(f"{name} offline implementation is in the shipped wheel")


def build_proposal_wheel(tree: Path, scratch: Path, checks: Checks) -> Path:
    dist = scratch / "dist"
    subprocess.run(  # noqa: S603 -- fixed tools and arguments
        ["uv", "build", "--wheel", "--no-sources", "--out-dir", str(dist)],  # noqa: S607 -- staged tool
        cwd=tree,
        env=tool_environment(),
        timeout=120,
        check=True,
    )
    wheels = list(dist.glob("*.whl"))
    if len(wheels) != 1:
        raise Refused("expected one proposal wheel")
    wheel = wheels[0]
    installed = scratch / "installed"
    check_wheel(wheel, checks)
    subprocess.run(  # noqa: S603 -- fixed tools and arguments
        ["uv", "pip", "install", "--no-deps", "--target", str(installed), str(wheel)],  # noqa: S607 -- staged tool
        cwd=tree,
        env=tool_environment(),
        timeout=60,
        check=True,
    )
    return installed


def run_installed_boundaries(tree: Path, installed: Path, checks: Checks) -> None:
    # A missing dependency, skipped case or zero collected tests must fail closed.
    runner = """
import json
import sys
from pathlib import Path
import os
import handoff
import qualification
import pytest

assert Path(handoff.__file__).is_relative_to(Path(os.environ['PYTHONPATH']))

assert Path(qualification.__file__).is_relative_to(Path(os.environ['PYTHONPATH']))

required = json.loads(sys.argv[1])
selectors = sys.argv[2:]
passed = []

class BoundaryResults:
    def pytest_runtest_logreport(self, report):
        if report.when != "call" or not report.passed or hasattr(report, "wasxfail"):
            return
        selector = report.nodeid
        if selector not in selectors:
            selector = selector.partition("[")[0]
        if selector in required:
            observations = [v for k, v in report.user_properties if k == "proposal"]
            if observations != [required[selector]]:
                return
        passed.append(selector)

status = pytest.main(["-q", *selectors], plugins=[BoundaryResults()])
if sorted(passed) != sorted(selectors):
    for selector in selectors:
        if passed.count(selector) != 1:
            print("Missing or repeated boundary evidence:", selector, file=sys.stderr)
    sys.exit(1)
sys.exit(status)
"""
    tests = list(dict.fromkeys(test for _, *cases in checks.values() for test in cases))
    required = {
        OBSERVATIONS[name]: name for name in checks.keys() & OBSERVATIONS.keys()
    }
    result = subprocess.run(  # noqa: S603 -- fixed tools and arguments
        [sys.executable, "-P", "-c", runner, json.dumps(required), *tests],
        cwd=tree,
        env={
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(tree.parent),
            "LANG": "C.UTF-8",
            "PERFENG_TEST_COSIGN": os.environ.get("PERFENG_TEST_COSIGN", ""),
            "PYTHONPATH": str(installed),
            "PERFENG_BOUNDARY_WHEEL": str(installed),
        },
        timeout=120,
        check=False,
    )
    if result.returncode:
        raise Refused(f"installed boundary check failed for {', '.join(checks)}")
