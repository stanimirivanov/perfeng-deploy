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

from installer.journey import artifacts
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
            descriptor="sha256:92c78fc4f17996481c20b5ed54ad0fba29cc6b8c40f7a53558b801f3149059e8",
            target="perfeng/c01-disposable",
            verified=[
                "setup",
                "receipt reopened",
                "vacancy",
                "image-reader",
                "root sync",
                "stage-inputs",
                "foundations",
                "database-roles",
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
            private_reads=2,
            claim_seals=2,
            sync_patches=2,
            job_posts=1,
            job_checks=1,
            controller_effects=2,
            sql_reads=7,
            stage_reads=229,
            control_reads=121,
            owner_control_reads=236,
            owner_control_sql=9,
            sync_recovery_reads=58,
            sync_recovery_sql=1,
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
                "stage-inputs:blocked",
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
    return suite


@pytest.mark.parametrize("index", [4, 5])
def test_over_budget_trace(report, index):
    calls = report[index].find("properties/property[@name='operator_calls']")
    calls.set("value", calls.get("value") + ",stage-inputs")
    with pytest.raises(ValueError, match="budget"):
        evidence(tostring(report), REVISION, HASHES)


def test_separate_journeys(report):
    result = evidence(tostring(report), REVISION, HASHES)
    assert result["last_success"] == "database-roles"
    assert result["installation"] == "incomplete"
    assert result["first_gap"]["operation"] == "keycloak-database"
    assert "ledger" in result["unreached"]
    assert result["isolated_foundations"]["sync-postgres"]["patch_requests"] == 1
    assert CANARY not in json.dumps(result) + summary(result)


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
        ("refused_job_seals", "1"),
        ("refused_job_posts", "1"),
        ("missing_server_syncs", "1"),
        ("job_posts", "2"),
        ("sync_patches", "3"),
        ("owner_control_reads", "0"),
        ("owner_control_sql", "0"),
        ("sync_recovery_reads", "0"),
        ("sync_recovery_sql", "0"),
        ("secret_creates", "2"),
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
    assert result["verified_by_session"] == ["unknown", "database-roles"]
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
        message = f"### Offline baseline failed · last verified per session {prefix}. No installation claim.\n"
        try:
            result = evidence(
                xml,
                os.environ["GITHUB_SHA"],
                artifacts(Path(os.environ["INSTALLER_DIST"])),
            )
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
