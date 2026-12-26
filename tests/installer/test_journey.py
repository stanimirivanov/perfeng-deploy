"""Contract checks and publication for the offline acceptance trace.

Locally, run the installer job's build and clean wheel steps with pinned tools,
a warm uv cache, RUNNER_TEMP, INSTALLER_DIST, INSTALLER_SITE and GITHUB_SHA set.
Then run its comparison step with JOURNEY_REPORT=$RUNNER_TEMP/installer.xml.
Only the resulting offline-journey.json is suitable for sharing. Review changes
to the expected path against independent evidence before updating the baseline.
"""

import json
import os
from pathlib import Path
from defusedxml.ElementTree import fromstring, tostring

import pytest

from installer.book import audit
from installer.journey import artifacts
from installer.owners import BOOTSTRAP, reviewed_owners
from installer.probes import sql_probes
from installer.journey_report import evidence, failed_progress, summary

REVISION = "a" * 40
HASHES = {"wheel": "b" * 64, "requirements": "c" * 64, "book": "d" * 64}
CANARY = "synthetic-private-reader-token"


def case(root, suite, name, **values):
    test = fromstring("<testcase><properties/><system-out/></testcase>")
    test.attrib.update(classname=suite, name=name)
    root.append(test)
    props = test[0]
    for key, value in {"revision": REVISION, **values}.items():
        for item in value if isinstance(value, list) else [value]:
            prop = fromstring("<property/>")
            prop.attrib.update(name=key, value=str(item))
            props.append(prop)
    test[1].text = CANARY
    return test


@pytest.fixture
def report():
    suite = fromstring("<testsuite/>")
    for name in ("test_clean_wheel_book", "test_repeat_clean_wheel_book"):
        case(
            suite,
            "tests.test_installer_wheel",
            name,
            **HASHES,
            descriptor="sha256:8ff58be08a8630b4b597cda91ff03727f0817ad143f1204d7681a9c632cad46c",
            target="perfeng/c01-disposable",
            verified=[
                "setup",
                "receipt reopened",
                "vacancy",
                "image-reader",
                "root sync",
                "stage-inputs",
                "foundations",
                "Storage and Operations bootstrap Secret",
                "Database CA",
                "Database roles Secret",
                "Database Keycloak Secret",
                "Infrastructure and Operations registry Secret",
                "owner deliveries",
                "cold pull",
                "preparation worklist",
                "roles preview",
                "roles approval",
                "original readiness consumed",
                "database-roles",
                "recovery sync-postgres",
                "recovery sync-seaweedfs",
            ],
            target_uid="00000000-0000-0000-0000-000000000057",
            reader_gets=3,
            root_creates=1,
            root_patches=1,
            root_effects=1,
            sync_effects=1,
            members=4,
            foundation_writes=0,
            missing_server_syncs=0,
            refused_job_posts=0,
            refused_job_seals=0,
            secret_creates=3,
            storage_posts=1,
            unauthorized_storage_posts=0,
            storage_creates=1,
            private_reads=2,
            claim_attempts=2,
            claim_seals=2,
            sync_patches=2,
            job_posts=1,
            unauthorized_job_posts=0,
            job_witnesses=1,
            job_checks=1,
            controller_effects=2,
            sql_foundation=1,
            sql_roles=4,
            role_login=["perfeng_migration", "perfeng_runtime"],
            sql_recovery_postgres=0,
            sql_recovery_seaweedfs=1,
            sql_missing_readiness=0,
            sql_altered_readiness=0,
            sql_target=0,
            sql_revision=0,
            sql_replacement=1,
            sql_unready=0,
            sql_postgres_attempt=0,
            sql_postgres_history=0,
            sql_seaweedfs_attempt=0,
            sql_seaweedfs_history=0,
            sql_ca=0,
            sql_destination=1,
            sql_database_issuer=2,
            sql_registry_issuer=2,
            sql_stale_version=2,
            sql_missing_ca=2,
            sql_worker=1,
            sql_absent_database=2,
            sql_replaced_database=2,
            sql_absent_keycloak=2,
            sql_replaced_keycloak=2,
            sql_absent_trust=2,
            sql_replaced_trust=2,
            sql_absent_registry=1,
            sql_replaced_registry=1,
            sql_missing_worker=1,
            sql_wrong_image=1,
            sql_wrong_workerUid=1,
            sql_wrong_cache=1,
            sql_total=41,
            sql_absent_bootstrap=2,
            sql_replaced_bootstrap=2,
            sql_bootstrap_issuer=2,
            owner_posts=5,
            owner_reads=7,
            owner_effects=5,
            worker_gets=4,
            worker_pulls=1,
            worker_cache_before=0,
            delivery_ms=2,
            pull_ms=103,
            approval_ms=250,
            stage_reads=237,
            control_reads=121,
            owner_control_reads=864,
            sync_recovery_reads=58,
            recovery_ms=[150, 200],
            foundation_execution=[
                "sync-postgres:original",
                "sync-postgres:original",
                "sync-seaweedfs:original",
                "roles-verified",
                "sync-postgres:snapshot",
                "sync-seaweedfs:snapshot",
            ],
            recovery_calls=2,
            cluster_reads=179,
            missing_child_reads=12,
            withheld_grant_reads=6,
            adapter="acquire-approved",
            invocation=[
                "verify-installer",
                "venv",
                "dependencies",
                "wheel",
                "acquire-approved",
                "acquire-approved",
                "vacancy",
                "image-reader",
                "compare-project",
                "preview-root",
                "create-root",
                "create-root",
                "preview-root-sync",
                "sync-root",
                "sync-root",
                "stage-inputs:blocked",
                "deliver-postgres-tls",
                "deliver-postgres-password",
                "deliver-seaweedfs",
                "sync-postgres",
                "sync-seaweedfs",
                "stage-inputs",
                "database-roles",
            ],
            elapsed_ms=[10] * 23,
            registry_gets=24,
            host_reads=11,
            receipts=1,
            reservations=0,
            unauthorized=0,
            receipt_loss="refused",
            private=CANARY,
        )
    for command in ("sync-postgres", "sync-seaweedfs"):
        case(
            suite,
            "tests.inputs.test_foundations",
            f"test_resume[{command}-selection]",
            adapter=command,
            patch_requests=1,
            simulated_effects=1,
            project_phase="foundations",
            root_patches=0,
            replacement_patches=0,
            drift_patches=0,
            recovery="already complete",
        )
    case(
        suite,
        "tests.inputs.test_database",
        "test_input_budget[database]",
        operator_calls="stage-inputs,deliver-postgres-tls,deliver-postgres-password",
        creates=2,
        private_reads=2,
    )
    case(
        suite,
        "tests.preparation.test_budget",
        "test_prompt[selection]",
        operator_calls="stage-inputs,database-roles,keycloak-database",
        claim_seals=2,
        job_posts=2,
        verifications=3,
        owner_previews=2,
    )
    for step, last in (
        ("e3-server", "stage-inputs"),
        ("database-roles", "roles approval"),
    ):
        case(
            suite,
            "tests.test_installer_wheel",
            f"test_empty_claim_patch[{step}]",
            attempts=1,
            seals=0,
            posts=0,
            witnesses=0,
            verifications=0,
            last_verified=last,
        )
    case(
        suite,
        "tests.test_installer_wheel",
        "test_storage_denial",
        attempts=1,
        seals=1,
        posts=1,
        denied=1,
        creates=0,
        syncs=0,
        jobs=0,
        last_verified="stage-inputs",
        private=CANARY,
    )
    for fault in ("missing", "altered"):
        case(
            suite,
            "tests.test_installer_wheel",
            f"test_broken_readiness_handoff[{fault}]",
            last_verified="stage-inputs",
            last_invocation="sync-seaweedfs",
            verified=[
                "setup",
                "receipt reopened",
                "vacancy",
                "image-reader",
                "root sync",
                "stage-inputs",
            ],
            invocation=[
                p.get("value")
                for p in suite[0].findall("properties/property[@name='invocation']")
            ][:-2],
            attempts_retained=2,
            sync_patches=2,
            controller_effects=2,
            roles_attempts=0,
            roles_seals=0,
            roles_posts=0,
            job_witnesses=0,
            owner_posts=0,
            sql_reads=1,
            recovery_calls=0,
            foundation_execution=[
                "sync-postgres:original",
                "sync-postgres:original",
                "sync-seaweedfs:original",
            ],
        )
    case(
        suite,
        "tests.test_installer_wheel",
        "test_early_readiness_recovery_rejected",
        verified=[
            "setup",
            "receipt reopened",
            "vacancy",
            "image-reader",
            "root sync",
            "stage-inputs",
        ],
        foundation_execution=[
            "sync-postgres:original",
            "sync-postgres:original",
            "sync-seaweedfs:original",
            "sync-postgres:snapshot",
        ],
        recovery_calls=1,
        early_recovery_refused="yes",
    )
    for fault, probes in (("swapped", 3), ("repeated", 4)):
        case(
            suite,
            "tests.test_installer_wheel",
            f"test_roles_login_refusal[{fault}]",
            denied_probes=probes,
            readback_probes=probes - 1,
            successor_probes=probes - 1,
            roles_posts=1,
            roles_seals=1,
        )
    for fault in ("missing", "unknown", "mis_scoped", "destination", "claim"):
        case(
            suite,
            "tests.preparation.test_budget",
            f"test_denied_writer[{fault}-selection]",
            denied=1,
            seals=1,
            posts=1,
            jobs=0,
            witnesses=0,
            verifications=0,
            private=f"Authorization: Bearer {CANARY} /private/session/authorization",
        )
    return suite


@pytest.mark.parametrize("index", [4, 5])
def test_over_budget_trace(report, index):
    calls = report[index].find("properties/property[@name='operator_calls']")
    calls.set("value", calls.get("value") + ",stage-inputs")
    with pytest.raises(ValueError, match="budget"):
        evidence(tostring(report), REVISION, HASHES)


def test_separate_journeys(report):
    result = evidence(tostring(report), REVISION, HASHES)
    assert result["continuous_per_session"]["sql_reads"] == 5
    assert result["last_success"] == "database-roles"
    assert result["installation"] == "incomplete"
    assert result["first_gap"]["operation"] == "keycloak-database"
    assert result["continuous_per_session"]["invocations"][-1] == "database-roles"
    assert result["recorded_per_session"]["role_logins"] == [
        "perfeng_migration",
        "perfeng_runtime",
    ]
    assert result["recovery_after_roles"] == dict(
        invocations=["sync-postgres", "sync-seaweedfs"],
        reads=58,
        sql_reads=1,
        elapsed_ms=[[150, 200], [150, 200]],
    )
    assert "original readiness" in summary(result)
    assert result["owner_elapsed_ms"][1]["pull_ms"] == 103
    probes = result["sql_probes_per_session"]
    assert probes["total"] == 41
    assert probes["continuous"]["total"] == 5
    assert probes["isolated"]["total"] == 1
    assert probes["continuous"]["cases"]["roles"] == 4
    assert probes["negative_controls"]["total"] == 35
    assert "Continuous checks used 1 for foundations and 4 for roles." in summary(
        result
    )
    assert "Isolated recovery used 1" in summary(result)
    assert "Negative controls used 35" in summary(result)
    assert "Storage and Operations" in summary(result)
    assert "ledger" in result["unreached"]
    assert result["isolated_foundations"]["sync-postgres"]["patch_requests"] == 1
    assert result["first_gap"]["kind"] == "separate approval"
    assert len(result["isolated_writer_controls"]) == 5
    assert result["isolated_storage_denial"]["denied"] == 1
    assert "0 unauthorized Storage POSTs" in summary(result)
    assert "0 unauthorized roles POSTs" in summary(result)
    for private in (CANARY, "Authorization:", "/private/session"):
        assert private not in json.dumps(result) + summary(result)


def test_stopping_point(report):
    result = evidence(tostring(report), REVISION, HASHES)
    assert (
        result["last_durable_result"]
        == "original roles Job UID, sealed claim and audit witness"
    )
    assert result["first_gap"]["operation"] == "keycloak-database"
    assert result["first_gap"]["owner"] == "Database and Infrastructure"
    assert (
        result["first_gap"]["next_action"]
        == "Obtain separate approval and enroll the Keycloak claim, writer and guards before continuing"
    )


@pytest.mark.parametrize("fault", ["missing", "altered"])
def test_broken_readiness_report(report, fault):
    result = evidence(tostring(report), REVISION, HASHES)
    control = result["isolated_readiness_controls"][fault]
    assert control["last_verified"] == "stage-inputs"
    assert control["first_missing"] == "foundations"
    assert control["roles_posts"] == control["roles_seals"] == 0
    assert control["attempts_retained"] == 2
    broken = report.find(f"testcase[@name='test_broken_readiness_handoff[{fault}]']")
    for key, value in (
        ("roles_posts", "1"),
        ("roles_attempts", "1"),
        ("owner_posts", "1"),
        ("last_verified", "database-roles"),
        ("attempts_retained", "0"),
        ("recovery_calls", "1"),
    ):
        prop = broken.find(f"properties/property[@name='{key}']")
        original = prop.get("value")
        prop.set("value", value)
        with pytest.raises(ValueError, match="readiness"):
            evidence(tostring(report), REVISION, HASHES)
        prop.set("value", original)
    report.remove(broken)
    with pytest.raises(ValueError, match="missing"):
        evidence(tostring(report), REVISION, HASHES)


@pytest.mark.parametrize(
    "name", ["test_clean_wheel_book", "test_broken_readiness_handoff[missing]"]
)
@pytest.mark.parametrize("fault", ["missing", "early-recovery"])
def test_actual_foundation_executions_required(report, name, fault):
    props = report.find(f"testcase[@name='{name}']/properties")
    executions = props.findall("property[@name='foundation_execution']")
    if fault == "missing":
        props.remove(executions[0])
    else:
        early = fromstring(
            '<property name="foundation_execution" value="sync-postgres:snapshot"/>'
        )
        props.insert(list(props).index(executions[2]) + 1, early)
    with pytest.raises(ValueError, match="foundation execution|readiness"):
        evidence(tostring(report), REVISION, HASHES)


def test_early_recovery_refusal_evidence(report):
    result = evidence(tostring(report), REVISION, HASHES)
    early = result["isolated_early_recovery_control"]
    assert early["recovery_calls"] == 1 and early["control_refused"] is True
    assert early["foundation_executions"][-1] == "sync-postgres:snapshot"
    test = report.find("testcase[@name='test_early_readiness_recovery_rejected']")
    report.remove(test)
    with pytest.raises(ValueError, match="missing"):
        evidence(tostring(report), REVISION, HASHES)


def test_missing_original_readiness_cannot_credit_roles(report):
    props = report[0].find("properties")
    props.remove(props.find("property[@name='verified'][@value='foundations']"))
    xml = tostring(report)
    with pytest.raises(ValueError, match="incomplete handoff"):
        evidence(xml, REVISION, HASHES)
    failure = failed_progress(xml, REVISION)
    assert failure["verified_by_session"][0] == "stage-inputs"
    assert failure["first_missing"][0] == "foundations"


@pytest.mark.parametrize(
    "key", ["posts", "seals", "denied", "jobs", "witnesses", "verifications"]
)
def test_denial_requires_no_success_or_replay(report, key):
    report[-1].find(f"properties/property[@name='{key}']").set("value", "2")
    with pytest.raises(ValueError, match="denied writer"):
        evidence(tostring(report), REVISION, HASHES)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("descriptor", "sha256:" + "f" * 64),
        ("target", "foreign"),
        ("revision", "other"),
        ("wheel", "unreviewed"),
        ("invocation", "sync-postgres"),
        ("unauthorized", "1"),
        ("receipts", "2"),
        ("reservations", "1"),
        ("receipt_loss", "passed"),
        ("elapsed_ms", CANARY),
        ("registry_gets", "23"),
        ("host_reads", "4"),
        ("members", "3"),
        ("claim_attempts", "3"),
        ("claim_seals", "1"),
        ("refused_job_seals", "1"),
        ("refused_job_posts", "1"),
        ("missing_server_syncs", "1"),
        ("job_posts", "2"),
        ("unauthorized_job_posts", "1"),
        ("job_witnesses", "0"),
        ("sync_patches", "3"),
        ("owner_posts", "4"),
        ("sql_absent_bootstrap", "0"),
        ("sql_bootstrap_issuer", "0"),
        ("sql_replaced_bootstrap", "0"),
        ("owner_effects", "4"),
        ("owner_reads", "6"),
        ("worker_pulls", "0"),
        ("worker_gets", "3"),
        ("worker_cache_before", "1"),
        ("approval_ms", CANARY),
        ("owner_control_reads", "0"),
        ("sql_worker", "0"),
        ("sync_recovery_reads", "0"),
        ("recovery_ms", CANARY),
        ("sql_recovery_seaweedfs", "0"),
        ("secret_creates", "2"),
        ("storage_posts", "2"),
        ("unauthorized_storage_posts", "1"),
        ("storage_creates", "0"),
        ("controller_effects", "1"),
        ("root_creates", "2"),
        ("sync_effects", "0"),
        ("reader_gets", "0"),
        ("foundation_writes", "1"),
        ("target_uid", "different"),
    ],
)
def test_corrupt_observation(report, key, value):
    report[1].find(f"properties/property[@name='{key}']").set("value", value)
    with pytest.raises(ValueError):
        evidence(tostring(report), REVISION, HASHES)


@pytest.mark.parametrize(
    "failure", ["skip", "missing", "extra", "jump", "advance", "early", "refusal"]
)
def test_unproven_progress(report, failure):
    test = report[0]
    props = test.find("properties")
    calls = props.findall("property[@name='invocation']")
    if failure == "skip":
        test.append(fromstring("<skipped/>"))
    elif failure == "missing":
        report.remove(test)
    elif failure == "extra":
        report.append(test)
    elif failure == "jump":
        props.remove(calls[-2])
        calls[-1].set("value", "sync-postgres")
    elif failure == "advance":
        calls[-1].set("value", "image-reader")
    elif failure == "early":
        props.remove(calls[-1])
    else:
        calls[-1].set("value", "image-reader:access-denied")
    with pytest.raises(ValueError):
        evidence(tostring(report), REVISION, HASHES)


def test_failed_prefix(report):
    report[0].find("properties/property[@name='verified']").set("value", CANARY)
    result = failed_progress(tostring(report), REVISION)
    assert result["verified_by_session"] == ["unknown", "foundations"]
    assert failed_progress(b"", REVISION)["verified_by_session"] == []


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("patch_requests", "2"),
        ("simulated_effects", "0"),
        ("project_phase", "root"),
        ("root_patches", "1"),
        ("replacement_patches", "1"),
        ("drift_patches", "1"),
        ("recovery", "submitted"),
    ],
)
def test_isolated_replay(report, key, value):
    report[2].find(f"properties/property[@name='{key}']").set("value", value)
    with pytest.raises(ValueError):
        evidence(tostring(report), REVISION, HASHES)


def test_publish_journey(tmp_path, report):
    """Run after the wheel cases, separately from any GitHub or target access."""
    if "JOURNEY_REPORT" in os.environ:
        source = Path(os.environ["JOURNEY_REPORT"])
        output = source.with_name("offline-journey.json")
        xml = source.read_bytes() if source.is_file() else b""
        failure = failed_progress(xml, os.environ["GITHUB_SHA"])
        prefix = ", ".join(failure["verified_by_session"]) or "unknown"
        gaps = ", ".join(failure["first_missing"]) or "unknown"
        message = f"### Offline baseline failed · last verified per session {prefix}. First missing handoffs {gaps}. No installation claim.\n"
        try:
            dist = Path(os.environ["INSTALLER_DIST"])
            audit((dist / "installer-runbook.md").read_text())
            result = evidence(xml, os.environ["GITHUB_SHA"], artifacts(dist))
            message = summary(result)
        except Exception:
            output.write_text(json.dumps(failure) + "\n")
            raise
        finally:
            if path := os.environ.get("GITHUB_STEP_SUMMARY"):
                with Path(path).open("a") as stream:
                    stream.write(message)
    else:
        output = tmp_path / "offline-journey.json"
        result = evidence(tostring(report), REVISION, HASHES)
    output.write_text(json.dumps(result, indent=2) + "\n")
    assert json.loads(output.read_text()) == result


@pytest.mark.parametrize("delta", [-1, 1])
def test_control_change(report, delta):
    before = evidence(tostring(report), REVISION, HASHES)
    for run in report[:2]:
        props = run.find("properties")
        props.find("property[@name='sql_destination']").set("value", str(1 + delta))
        props.find("property[@name='sql_total']").set("value", str(41 + delta))
    # Two matching sessions still cannot silently change the reviewed measurements.
    with pytest.raises(ValueError, match="SQL case"):
        evidence(tostring(report), REVISION, HASHES)
    # Exercise the projection separately from the publication gate.
    measured = {
        prop.get("name")[4:]: int(prop.get("value"))
        for prop in props
        if prop.get("name").startswith("sql_")
    }
    total = measured.pop("total")
    after = dict(before, sql_probes_per_session=sql_probes(measured, total))
    assert f"Negative controls used {35 + delta} " in summary(after)
    assert f"SQL probes per session totaled {41 + delta}." in summary(after)
    expected = before["sql_probes_per_session"]
    expected["negative_controls"]["cases"]["destination"] += delta
    expected["negative_controls"]["total"] += delta
    expected["total"] += delta
    assert after == before


@pytest.mark.parametrize(
    "fault", ["missing", "duplicate", "moved", "total", "unknown", "stale", "private"]
)
def test_invalid_sql_report(report, fault):
    for run in report[:2]:
        props = run.find("properties")
        zero = props.find("property[@name='sql_unready']")
        if fault == "missing":
            props.remove(zero)
        elif fault == "duplicate":
            props.append(zero)
        elif fault == "moved":
            props.find("property[@name='sql_roles']").set("value", "3")
            props.find("property[@name='sql_foundation']").set("value", "2")
        elif fault == "total":
            props.find("property[@name='sql_total']").set("value", "16")
        elif fault == "private":
            zero.set("value", CANARY)
        else:
            zero.set("name", "sql_" + CANARY if fault == "unknown" else "sql_reads")
    with pytest.raises(ValueError) as error:
        evidence(tostring(report), REVISION, HASHES)
    assert CANARY not in str(error.value)


@pytest.mark.parametrize(
    "event",
    [
        "Storage and Operations bootstrap Secret",
        "Database CA",
        "Infrastructure and Operations registry Secret",
        "cold pull",
        "roles approval",
    ],
)
def test_fixture_insertion(report, event):
    for case in report[:2]:
        props = case.find("properties")
        props.remove(props.find(f"property[@name='verified'][@value='{event}']"))
    xml = tostring(report)
    with pytest.raises(ValueError):
        evidence(xml, REVISION, HASHES)
    assert failed_progress(xml, REVISION)["verified_by_session"] == ["foundations"] * 2
    assert failed_progress(xml, REVISION)["first_missing"] == [event] * 2


@pytest.mark.parametrize("fault", ["omitted", "wrong owner", "no consumer"])
def test_incomplete_preparation_contract(fault):
    inputs = json.loads(Path("release/delivery.json").read_bytes())["inputs"]
    rows = {
        r["name"]: dict(requirement=r)
        for r in inputs
        if r["namespace"] == "perf-platform"
        and r["stage"] in ("foundations", "preparation")
    }
    row = rows[BOOTSTRAP]["requirement"]
    row.update(
        keys=["access-key", "secret-key"],
        optional=False,
        wholeObject=False,
        consumers=[
            dict(kind="Job", name="perfeng-checkout-439-bucket-", stage="preparation")
        ],
    )
    assert reviewed_owners(rows)[BOOTSTRAP] == "Storage and Operations"
    if fault == "omitted":
        del rows[BOOTSTRAP]
    elif fault == "wrong owner":
        row["role"] = "Database"
    else:
        row["consumers"] = []
    with pytest.raises(AssertionError):
        reviewed_owners(rows)


@pytest.mark.parametrize("event", ["recovery sync-postgres", "recovery sync-seaweedfs"])
def test_recovery_before_consumption(report, event):
    for case in report[:2]:
        props = case.find("properties")
        recovery = props.find(f"property[@name='verified'][@value='{event}']")
        consumer = props.find(
            "property[@name='verified'][@value='original readiness consumed']"
        )
        props.remove(recovery)
        props.insert(list(props).index(consumer), recovery)
    xml = tostring(report)
    with pytest.raises(ValueError, match="incomplete handoff"):
        evidence(xml, REVISION, HASHES)
    assert (
        failed_progress(xml, REVISION)["first_missing"]
        == ["original readiness consumed"] * 2
    )


@pytest.mark.parametrize("substitute", ["perfeng_migration", "postgres", CANARY])
def test_probe_total_cannot_replace_distinct_users(report, substitute):
    for run in report[:2]:
        roles = run.findall("properties/property[@name='role_login']")
        roles[1].set("value", substitute)
    with pytest.raises(ValueError, match="distinct role logins") as error:
        evidence(tostring(report), REVISION, HASHES)
    assert CANARY not in str(error.value)


@pytest.mark.parametrize(
    "field",
    [
        "denied_probes",
        "readback_probes",
        "successor_probes",
        "roles_seals",
        "roles_posts",
    ],
)
def test_failed_login_preserves_attempt(report, field):
    case = report.find("testcase[@name='test_roles_login_refusal[repeated]']")
    case.find(f"properties/property[@name='{field}']").set("value", "0")
    with pytest.raises(ValueError, match="login refusal"):
        evidence(tostring(report), REVISION, HASHES)


@pytest.mark.parametrize("step", ["e3-server", "database-roles"])
@pytest.mark.parametrize(
    "field",
    ["attempts", "seals", "posts", "witnesses", "verifications", "last_verified"],
)
def test_empty_patch_cannot_advance(report, step, field):
    case = report.find(f"testcase[@name='test_empty_claim_patch[{step}]']")
    case.find(f"properties/property[@name='{field}']").set("value", "2")
    with pytest.raises(ValueError, match="claim transition"):
        evidence(tostring(report), REVISION, HASHES)


@pytest.mark.parametrize(
    "field",
    [
        "attempts",
        "seals",
        "posts",
        "denied",
        "creates",
        "syncs",
        "jobs",
        "last_verified",
    ],
)
def test_storage_denial_cannot_advance(report, field):
    case = report.find("testcase[@name='test_storage_denial']")
    case.find(f"properties/property[@name='{field}']").set("value", "2")
    with pytest.raises(ValueError, match="Storage denial"):
        evidence(tostring(report), REVISION, HASHES)


@pytest.mark.parametrize("fault", ["absent", "missing", "duplicate"])
def test_incomplete_storage_evidence(report, fault):
    case = report.find("testcase[@name='test_storage_denial']")
    if fault == "absent":
        report.remove(case)
    elif fault == "missing":
        case[0].remove(case.find("properties/property[@name='denied']"))
    else:
        report[0][0].append(
            report[0].find("properties/property[@name='storage_creates']")
        )
    with pytest.raises(ValueError):
        evidence(tostring(report), REVISION, HASHES)
