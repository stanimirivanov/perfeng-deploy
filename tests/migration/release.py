"""Retained migration release checks."""

from pathlib import Path

import yaml
from activation.stage import (
    input_row,
    staged_release,
)
from migration_wire import (
    SERVER_ADDRESS,
)

from handoff.models import Record

IMAGE = "ghcr.io/stanimirivanov/perfeng-control-plane@sha256:" + "c" * 64


REVISION = "a" * 40


MIGRATION = "perfeng-checkout-439-migration"


NAMESPACE = "perf-platform"


JOB_CONTROLLER_UID = "job-controller-uid"


DATABASE_DESTINATION = {
    "database": "perfeng",
    "databaseOid": 16413,
    "schema": "perfeng_control",
    "serverAddress": SERVER_ADDRESS,
    "systemIdentifier": "7590053841817606305",
    "tlsCaDigest": "sha256:" + "d" * 64,
    "tlsHost": "postgres.perf-platform.svc.cluster.local",
    "tlsMode": "verify-full",
    "tlsPort": 5432,
}


def migration_release(*, include_member=True, image=IMAGE):
    value = staged_release()
    value.selection["runtimeTemplates"]["deployment"] = "unused-in-fixture"
    value.deliveries["inputs"].extend(
        [
            input_row("perfeng-control-plane-registry", "Secret", "Registry"),
            input_row("perfeng-control-plane-database", "Secret", "Database"),
            input_row("perfeng-checkout-439-postgres-ca", "ConfigMap", "Database"),
        ]
    )
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "control-plane", "namespace": NAMESPACE},
        "spec": {
            "template": {
                "spec": {"containers": [{"name": "control-plane", "image": IMAGE}]}
            }
        },
    }
    value.graph.append(
        Record("preparation", value.revision, "preparation", NAMESPACE, deployment)
    )
    job = yaml.safe_load(
        (Path(__file__).parents[2] / "release/preparation/migration.yaml").read_text()
    )
    job["metadata"]["annotations"] = {
        "perfeng.io/source-revision": REVISION,
        "perfeng.io/test-note": 'Résumé <input> & "quotes"',
    }
    job["spec"]["template"]["spec"]["containers"][0]["image"] = image
    if include_member:
        value.native.append(
            Record("named-preparation", value.revision, "preparation", NAMESPACE, job)
        )
    else:
        member_names = {
            "perfeng-control-plane-registry",
            "perfeng-control-plane-database",
            "perfeng-checkout-439-postgres-ca",
        }
        value.deliveries["inputs"] = [
            row for row in value.deliveries["inputs"] if row["name"] not in member_names
        ]
    return value


def without_migration():
    return migration_release(include_member=False)


def mismatched_migration():
    return migration_release(image=IMAGE[:-1] + "b")
