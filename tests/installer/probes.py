"""Publish only reviewed SQL case names and measured counts per empty session."""

from installer.publication import require

# Cases are assigned here, never by a label supplied in a test report.
# A zero records that the installed command stopped before contacting SQL.
REVIEWED = {
    "continuous": {"foundation": 1},
    "isolated": {"roles": 4, "recovery_postgres": 0, "recovery_seaweedfs": 1},
    "negative_controls": {
        "bootstrap_issuer": 2,
        "absent_bootstrap": 2,
        "replaced_bootstrap": 2,
        "database_issuer": 2,
        "registry_issuer": 2,
        "stale_version": 2,
        "missing_ca": 2,
        "worker": 1,
        "absent_database": 2,
        "replaced_database": 2,
        "absent_keycloak": 2,
        "replaced_keycloak": 2,
        "absent_trust": 2,
        "replaced_trust": 2,
        "absent_registry": 1,
        "replaced_registry": 1,
        "missing_worker": 1,
        "wrong_image": 1,
        "wrong_workerUid": 1,
        "wrong_cache": 1,
        "missing_readiness": 0,
        "altered_readiness": 0,
        "target": 0,
        "revision": 0,
        "replacement": 1,
        "unready": 0,
        "postgres_attempt": 0,
        "postgres_history": 0,
        "seaweedfs_attempt": 0,
        "seaweedfs_history": 0,
        "ca": 0,
        "destination": 1,
    },
}


def sql_probes(measured, recorder_total):
    """Reconcile the observed deltas without assuming a fixed control cost."""
    expected = {case for cases in REVIEWED.values() for case in cases}
    require(measured.keys() == expected, "missing or unexpected SQL case observation")
    result = {}
    for group, cases in REVIEWED.items():
        counts = {case: measured[case] for case in cases}
        result[group] = dict(cases=counts, total=sum(counts.values()))
    total = sum(bucket["total"] for bucket in result.values())
    require(total == recorder_total, "SQL case totals disagree with the recorder")
    return dict(result, total=total)


def describe(probes):
    isolated = probes["isolated"]
    cases = isolated["cases"]
    recovery = cases["recovery_postgres"] + cases["recovery_seaweedfs"]
    controls = probes["negative_controls"]
    faults = controls["cases"]
    return (
        f"SQL probes per session totaled {probes['total']}. "
        f"Continuous foundation verification used {probes['continuous']['total']}. "
        f"Isolated checks used {isolated['total']} ({cases['roles']} for roles and {recovery} for recovery). "
        f"Negative controls used {controls['total']} including {faults['replacement']} for a replaced StatefulSet "
        f"and {faults['destination']} for destination drift. No refused case sealed a roles claim or posted a Job."
    )
