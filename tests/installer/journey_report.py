"""Publish allowlisted observations from the wheel job, never its raw JUnit log."""

from collections import defaultdict
import re

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from installer.book import OFFLINE_STOP, STAGES, check_trace
from installer.journey import (
    BASELINE,
    DESCRIPTOR,
    FOUNDATION_EXECUTIONS,
    RECOVERY_EXECUTIONS,
    TARGET,
    validate,
)
from installer.publication import require
from installer.probes import REVIEWED, describe, sql_probes

WHEEL = "tests.test_installer_wheel"
FOUNDATIONS = "tests.inputs.test_foundations"
UID = "00000000-0000-0000-0000-000000000057"
MILESTONES = [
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
]
COUNTS = dict(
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
    stage_reads=237,
    control_reads=121,
    owner_control_reads=864,
    owner_posts=5,
    owner_reads=7,
    owner_effects=5,
    worker_gets=4,
    worker_pulls=1,
    worker_cache_before=0,
    sync_recovery_reads=58,
    cluster_reads=179,
    missing_child_reads=12,
    withheld_grant_reads=6,
)


def passed(report, suite, name, revision):
    """Reject missing, repeated, failed, skipped or stale cases."""
    cases = [
        case
        for case in report.iter("testcase")
        if (case.get("classname"), case.get("name")) == (suite, name)
    ]
    require(len(cases) == 1, f"{name} missing or duplicated")
    case = cases[0]
    require(
        all(child.tag in {"properties", "system-out", "system-err"} for child in case),
        f"{name} did not pass",
    )
    fields = defaultdict(list)
    for prop in case.findall("properties/property"):
        fields[prop.get("name", "")].append(prop.get("value"))
    require(fields["revision"] == [revision], f"{name} stale revision")
    return fields


def count(value):
    require(
        isinstance(value, str) and re.fullmatch("[0-9]{1,9}", value),
        "invalid observation",
    )
    return int(value)


def metric(fields, name):
    require(len(fields[name]) == 1, "missing or duplicate observation")
    return count(fields[name][0])


def session(fields, digests):
    validate(fields["invocation"])
    require(
        sorted(fields["role_login"]) == ["perfeng_migration", "perfeng_runtime"],
        "distinct role logins required",
    )
    require(fields["verified"] == MILESTONES, "incomplete handoff")
    require(
        fields["foundation_execution"] == FOUNDATION_EXECUTIONS + RECOVERY_EXECUTIONS
        and metric(fields, "recovery_calls") == 2,
        "unexpected foundation execution or recovery order",
    )
    require(not any(k.endswith("_sql") for k in fields), "stale SQL counters")
    measured = {
        key.removeprefix("sql_"): metric(fields, key)
        for key in fields
        if key.startswith("sql_") and key != "sql_total"
    }
    probes = sql_probes(measured, metric(fields, "sql_total"))
    require(
        all(probes[k]["cases"] == v for k, v in REVIEWED.items()),
        "unreviewed SQL case change",
    )
    observed = {name: metric(fields, name) for name in COUNTS}
    require(observed == COUNTS, "unexpected activation requests or effects")
    for key, expected in {
        **digests,
        "descriptor": DESCRIPTOR,
        "target": TARGET,
        "target_uid": UID,
        "adapter": "acquire-approved",
        "receipt_loss": "refused",
    }.items():
        require(fields[key] == [expected], f"unexpected {key}")
    times = [count(value) for value in fields["elapsed_ms"]]
    require(len(times) == len(fields["invocation"]), "incomplete measurements")
    recovery_times = [count(value) for value in fields["recovery_ms"]]
    require(len(recovery_times) == 2, "incomplete recovery measurements")
    requests = metric(fields, "registry_gets")
    reads = metric(fields, "host_reads")
    unauthorized = metric(fields, "unauthorized")
    reservations = metric(fields, "reservations")
    receipts = metric(fields, "receipts")
    require(requests == 24 and reads == 11, "missing registry or host observations")
    require(
        unauthorized == reservations == 0 and receipts == 1,
        "unexpected write or replay",
    )
    return (
        {
            **observed,
            "role_logins": sorted(fields["role_login"]),
            "foundation_executions": fields["foundation_execution"],
            "invocations": fields["invocation"],
            "registry_gets": requests,
            "host_reads": reads,
            "unauthorized_requests": unauthorized
            + observed["unauthorized_job_posts"]
            + observed["unauthorized_storage_posts"],
            "unauthorized_registry_requests": unauthorized,
            "reservations": reservations,
            "local_receipts": receipts,
            "duplicate_effects": receipts
            - 1
            + observed["root_effects"]
            - 1
            + observed["storage_creates"]
            - 1
            + observed["sync_effects"]
            - 1,
            "withheld_receipt": "vacancy refused",
        },
        times,
        probes,
        {key: metric(fields, key) for key in ("delivery_ms", "pull_ms", "approval_ms")},
        recovery_times,
    )


def isolated(report, revision, command):
    fields = passed(report, FOUNDATIONS, f"test_resume[{command}-selection]", revision)
    require(
        fields["adapter"] == [command]
        and fields["project_phase"] == ["foundations"]
        and fields["recovery"] == ["already complete"],
        "unexpected foundation fixture",
    )
    requests = metric(fields, "patch_requests")
    effects = metric(fields, "simulated_effects")
    refused = {
        key: metric(fields, key)
        for key in ("root_patches", "replacement_patches", "drift_patches")
    }
    require(not any(refused.values()), "unauthorized foundation PATCH")
    require(requests == effects == 1, "missing or repeated foundation sync")
    return {
        "phase": "foundations",
        **refused,
        "patch_requests": requests,
        "simulated_effects": effects,
        "recovery": "already complete",
    }


def budgets(report, revision):
    cases = {
        "database": (
            "tests.inputs.test_database",
            "test_input_budget[database]",
            dict(creates=2, private_reads=2),
        ),
        "preparation": (
            "tests.preparation.test_budget",
            "test_prompt[selection]",
            dict(claim_seals=2, job_posts=2, verifications=3, owner_previews=2),
        ),
    }
    results = {}
    for stage, (suite, name, expected) in cases.items():
        fields = passed(report, suite, name, revision)
        require(
            len(fields["operator_calls"]) == 1, "missing or duplicate operator trace"
        )
        calls = fields["operator_calls"][0].split(",")
        check_trace(stage, calls)
        actual = {key: metric(fields, key) for key in expected}
        require(actual == expected, "unexpected stage requests or verifications")
        results[stage] = dict(operator_calls=calls, **actual)
    return results


def claim_controls(report, revision):
    """Require each interrupted session to stop at its own predecessor."""
    controls = {}
    expected = dict(attempts=1, seals=0, posts=0, witnesses=0, verifications=0)
    for step, last in (
        ("e3-server", "stage-inputs"),
        ("database-roles", "roles approval"),
    ):
        fields = passed(report, WHEEL, f"test_empty_claim_patch[{step}]", revision)
        counts = {key: metric(fields, key) for key in expected}
        require(
            counts == expected and fields["last_verified"] == [last],
            "unexpected claim transition or successor",
        )
        controls[step] = dict(counts, last_verified=last)
    return controls


def storage_denial(report, revision):
    fields = passed(report, WHEEL, "test_storage_denial", revision)
    expected = dict(attempts=1, seals=1, posts=1, denied=1, creates=0, syncs=0, jobs=0)
    counts = {key: metric(fields, key) for key in expected}
    require(
        counts == expected and fields["last_verified"] == ["stage-inputs"],
        "unexpected Storage denial effects or successor",
    )
    return dict(counts, last_verified="stage-inputs")


def readiness_controls(report, revision):
    """The broken producer handoff cannot credit its consumer or recovery."""
    controls = {}
    expected = dict(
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
    )
    prefix = MILESTONES[: MILESTONES.index("foundations")]
    invocations = BASELINE[: BASELINE.index("sync-seaweedfs") + 1]
    for fault in ("missing", "altered"):
        fields = passed(
            report, WHEEL, f"test_broken_readiness_handoff[{fault}]", revision
        )
        counts = {key: metric(fields, key) for key in expected}
        require(
            counts == expected
            and fields["last_verified"] == [prefix[-1]]
            and fields["last_invocation"] == [invocations[-1]]
            and fields["verified"] == prefix
            and fields["invocation"] == invocations
            and fields["foundation_execution"] == FOUNDATION_EXECUTIONS,
            "broken readiness handoff credited a successor or replay",
        )
        controls[fault] = dict(
            counts,
            last_verified=prefix[-1],
            first_missing="foundations",
            invocations=invocations,
            foundation_executions=fields["foundation_execution"],
        )
    return controls


def early_recovery_control(report, revision):
    fields = passed(report, WHEEL, "test_early_readiness_recovery_rejected", revision)
    observed = fields["foundation_execution"]
    calls = metric(fields, "recovery_calls")
    require(
        observed == [*FOUNDATION_EXECUTIONS, "sync-postgres:snapshot"]
        and fields["verified"] == MILESTONES[: MILESTONES.index("foundations")]
        and calls == 1
        and fields["early_recovery_refused"] == ["yes"],
        "unexpected early recovery control evidence",
    )
    return dict(
        foundation_executions=observed, recovery_calls=calls, control_refused=True
    )


def writer_controls(report, revision):
    expected = dict(denied=1, seals=1, posts=1, jobs=0, witnesses=0, verifications=0)
    controls = {}
    for fault in ("missing", "unknown", "mis_scoped", "destination", "claim"):
        fields = passed(
            report,
            "tests.preparation.test_budget",
            f"test_denied_writer[{fault}-selection]",
            revision,
        )
        counts = {key: metric(fields, key) for key in expected}
        require(counts == expected, "unexpected denied writer effects or replay")
        controls[fault] = counts
    return controls


def login_controls(report, revision):
    """Count post-dispatch refusals separately from both successful sessions."""
    controls = {}
    for fault, probes in (("swapped", 3), ("repeated", 4)):
        fields = passed(report, WHEEL, f"test_roles_login_refusal[{fault}]", revision)
        expected = dict(
            roles_seals=1,
            roles_posts=1,
            denied_probes=probes,
            readback_probes=probes - 1,
            successor_probes=probes - 1,
        )
        counts = {key: metric(fields, key) for key in expected}
        require(
            counts == expected and "database-roles" not in fields["verified"],
            "unexpected login refusal, replay or verification",
        )
        controls[fault] = counts
    return controls


def evidence(xml, revision, digests):
    """Compare two sessions without copying untrusted diagnostics into the summary."""
    report = ElementTree.fromstring(xml)
    require(
        all(
            report.find(f".//{tag}") is None for tag in ("skipped", "failure", "error")
        ),
        "wheel checks incomplete",
    )
    runs = [
        session(passed(report, WHEEL, name, revision), digests)
        for name in ("test_clean_wheel_book", "test_repeat_clean_wheel_book")
    ]
    first, repeat = runs
    recorded, _, probes, _, _ = first
    require(recorded == repeat[0] and probes == repeat[2], "clean sessions disagree")
    steps = recorded["invocations"]
    require(re.fullmatch("[a-f0-9]{40}", revision), "expected Git revision")
    require(
        steps[-1] == OFFLINE_STOP["last_success"],
        "offline stopping point disagrees with trace",
    )
    return {
        "revision": revision,
        "artifact_sha256": digests,
        "descriptor": DESCRIPTOR,
        "selected_target": TARGET,
        "enrolled_target_uid": UID,
        "baseline": "passed",
        "installation": "incomplete",
        "recorded_per_session": recorded,
        "isolated_claim_controls": claim_controls(report, revision),
        "isolated_readiness_controls": readiness_controls(report, revision),
        "isolated_early_recovery_control": early_recovery_control(report, revision),
        "isolated_storage_denial": storage_denial(report, revision),
        "isolated_writer_controls": writer_controls(report, revision),
        "isolated_login_controls": login_controls(report, revision),
        "sql_probes_per_session": probes,
        "continuous_per_session": {
            "invocations": steps,
            "sql_reads": probes["continuous"]["total"],
        },
        "recovery_after_roles": {
            "invocations": [
                entry.removesuffix(":snapshot")
                for entry in recorded["foundation_executions"]
                if entry.endswith(":snapshot")
            ],
            "reads": recorded["sync_recovery_reads"],
            "sql_reads": sum(
                probes["isolated"]["cases"][k]
                for k in ("recovery_postgres", "recovery_seaweedfs")
            ),
            "elapsed_ms": [run[4] for run in runs],
        },
        "recorded_owner_interventions": MILESTONES[
            7 : MILESTONES.index("roles approval") + 1
        ],
        "owner_elapsed_ms": [run[3] for run in runs],
        "handoffs": [
            ["verify-installer", "verified installer files", "setup"],
            ["venv", "dependencies", "wheel", "installed launcher"],
            ["acquire-approved", "receipt", "reopen", "vacancy"],
            [
                "vacancy",
                "image-reader",
                "Infrastructure plan, registration and observer",
                "compare-project",
            ],
            [
                "preview-root",
                "create approval",
                "create-root",
                "original UID",
                "preview-root-sync",
            ],
            [
                "preview-root-sync",
                "sync approval",
                "sync-root",
                "observed members",
                "stage-inputs",
            ],
            [
                "stage-inputs",
                "Database TLS and password receipts",
                "Database assertions",
            ],
            [
                "deliver-seaweedfs",
                "Storage verification",
                "sync-postgres",
                "sync-seaweedfs",
                "verified readiness",
            ],
            [
                "original readiness bytes and digest",
                "Storage and Operations bootstrap Secret, Database inputs and registry Secret read back",
                "versioned assertions and Infrastructure cold pull",
                "eligible preparation worklist",
            ],
            [
                "independent roles preview, approval and claim",
                "database-roles",
                "original readiness consumed before fresh-process recovery",
                "authenticated Job and matching witness",
                "distinct simulated migration and runtime logins with the Job bindings",
            ],
        ],
        "elapsed_ms_by_invocation": [run[1] for run in runs],
        **OFFLINE_STOP,
        "unreached": [
            "keycloak-database",
            *list(STAGES)[list(STAGES).index("ledger") :],
        ],
        "controls_outside_continuous_path": [
            "installer member substitutions and missing, altered, expired or mismatched approval",
            "matching installer re-acquisition",
            "missing or incompatible host tools and SOPS selection",
            "withheld receipt",
            "missing reader enrollment",
            "withheld create and sync grants",
            "missing child blocks the worklist and the Database writer",
            "missing server input blocked foundation sync",
            "missing Storage authorization stopped delivery after one seal without a Secret or sync",
            "empty Storage and roles patches stopped before dispatch in separate sessions",
            "fresh-process recovery from a separate foundation snapshot after roles without replay",
            "replacement attempt or later deployment for either child before the roles claim",
            "Infrastructure substitution for Database or registry owner, stale Keycloak version, missing CA evidence and registry assertion substituted for worker evidence",
            "Storage and Operations bootstrap Secret absent, replaced or signed by Infrastructure alone",
            "each preparation object absent or replaced, worker proof missing or wrong image, worker UID or cache",
            "missing or altered readiness, target, revision, StatefulSet UID, readiness loss, CA and destination drift",
            "occupied port",
            "unenrolled live-writer and cold-worker checks",
            "invalid arguments",
        ],
        "simulations": [
            "prior Operations provisioning and independent selection with fixture evidence",
            "signed installer fixture with shipped package names",
            "loopback registry",
            "host tools and vacancy port",
            "synthetic reader enrollment",
            "Infrastructure plan and observer, root-only project, admission and separate Operations grants",
            "Kubernetes and Argo with lost root replies, PostgreSQL kubectl exit and SeaweedFS process timeout after accepted syncs",
            "Database, Storage and Operations private deliveries, assertions and approvals",
            "Infrastructure worker pull, admission grants and independent Job audit",
            "StatefulSet controller, PostgreSQL TLS and SQL responses and Job controller",
        ],
        "operator_interventions": None,
        "owner_wait_ms": None,
        "pending": [
            "#12 real Operations selection and custody",
            "#8 storage authority",
            "#120 native admission",
            "#121 owner decision",
            "#73 independent acceptance",
        ],
        "isolated_budgets": budgets(report, revision),
        "isolated_foundations": {
            name: isolated(report, revision, name)
            for name in ("sync-postgres", "sync-seaweedfs")
        },
    }


def summary(result):
    run = result["recorded_per_session"]
    gap = result["first_gap"]
    denied = result["isolated_login_controls"]
    commands = " → ".join(result["continuous_per_session"]["invocations"])
    patches = ", ".join(
        f"{name} {case['patch_requests']} PATCH / {case['simulated_effects']} effect"
        for name, case in result["isolated_foundations"].items()
    )
    return (
        "### Offline baseline passed · installation incomplete\n\n"
        f"`{commands}`\n\n"
        f"Each empty session recorded {len(run['invocations'])} invocations. Both verified **{result['last_success']}** with distinct simulated migration and runtime logins. The durable result is the {result['last_durable_result']}. The roles command consumed the original readiness bytes before recovery. "
        f"Two fresh sync processes used a separate foundation snapshot and {run['sync_recovery_reads']} reads without replay. "
        f"Each recorded {run['registry_gets']} public registry GETs, {run['reader_gets']} private registry GETs, {run['cluster_reads']} cluster reads through the worklist, {run['host_reads']} host reads, "
        f"{run['unauthorized_registry_requests']} unauthorized public registry methods and {run['duplicate_effects']} duplicate effects. "
        "One root create and one sync PATCH each produced one effect. Missing child blocked foundation delivery. "
        f"Through roles, each session recorded {run['stage_reads']} cluster reads, three foundation Secret creates, {run['claim_attempts']} conditional claim attempts, {run['claim_seals']} seals, two sync PATCHes and one authenticated roles Job POST. "
        f"Each recorded {run['storage_posts']} Storage POST, {run['unauthorized_storage_posts']} unauthorized Storage POSTs and {run['storage_creates']} server Secret create. "
        "A separate missing-header control denied one Storage POST after one seal with no create, sync or retry. "
        f"Each recorded {run['unauthorized_job_posts']} unauthorized roles POSTs and {run['job_witnesses']} matching audit witness. "
        "Separate empty Storage and roles patches each stopped before a seal or POST. "
        f"Separate writer controls denied {len(result['isolated_writer_controls'])} requests, each after one seal with no Job, witness or replay. "
        f"Separate swapped-binding and repeated-user controls used {denied['swapped']['denied_probes']} and {denied['repeated']['denied_probes']} simulated SQL probes on the first attempt. "
        "Each retained one seal and one Job. Readback and the Keycloak successor refused without replay. "
        f"During preparation, owners including Storage and Operations made {run['owner_posts']} creates with {run['owner_effects']} effects. Owner and worker reads totaled {run['owner_reads']}. The recorded cold worker used {run['worker_gets']} registry GETs for one pull. "
        f"Separate owner controls used {run['owner_control_reads']} cluster reads. "
        f"{describe(result['sql_probes_per_session'])} "
        "Missing server input blocked sync. Readiness faults spent no Job claim and sent no Job request. "
        "Separate missing and altered original readiness controls stopped at the foundation worklist with both original attempts retained, two sync effects and zero preparation owner creates, roles claim attempts, roles POSTs or recovery calls. An injected early snapshot readback executed once and invalidated the broken-readiness control.\n\n"
        f"**{gap['operation']}** awaits {gap['kind']} ({gap['reason']}). "
        f"{gap['owner']} · {gap['next_action']}. Keycloak and later stages remain unreached.\n\n"
        "Separate three-call recordings include each initial worklist. Database recorded two creates and two private reads. "
        "Preparation recorded two owner previews, two seals, two Job POSTs and three Job verifications including the predecessor. "
        "Isolated foundation simulations refused root phase, replaced UID and project drift "
        f"without a PATCH. With approval, {patches}. Both recovered without replay. "
        "These do not extend the journey. Human effort and owner waits are unknown. "
        "Independent acceptance remains pending. See the offline journey JSON for timings and scope.\n"
    )


def failed_progress(xml, revision):
    """Report only independently checked milestones, never error text or raw values."""
    result = {
        "baseline": "failed",
        "installation": "unproven",
        "verified_by_session": [],
        "first_missing": [],
    }
    try:
        report = ElementTree.fromstring(xml)
    except (ElementTree.ParseError, DefusedXmlException):
        return result
    foundations = MILESTONES.index("foundations") + 1
    for name in ("test_clean_wheel_book", "test_repeat_clean_wheel_book"):
        cases = [
            case
            for case in report.iter("testcase")
            if case.get("classname") == WHEEL and case.get("name") == name
        ]
        last = gap = "unknown"
        if len(cases) == 1:
            props = cases[0].findall("properties/property")
            revisions = [p.get("value") for p in props if p.get("name") == "revision"]
            seen = [p.get("value") for p in props if p.get("name") == "verified"]
            if revisions == [revision] and seen:
                # A failed run cannot establish preparation continuity. Locate the first
                # missing producer from the allowlist without echoing any raw labels.
                matched = 0
                for expected, actual in zip(MILESTONES, seen, strict=False):
                    if expected != actual:
                        break
                    matched += 1
                if matched:
                    last = MILESTONES[min(matched, foundations) - 1]
                    if matched < len(MILESTONES):
                        gap = MILESTONES[matched]
        result["first_missing"].append(gap)
        result["verified_by_session"].append(last)
    return result
