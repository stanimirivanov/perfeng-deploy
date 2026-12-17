"""Retain both native Jobs and all due input categories in a signed fixture."""

from pathlib import Path
import yaml
from activation.stage import input_row
from installer.reader import image_release, NS
from handoff.models import Record

STEPS = ("database-roles", "keycloak-database")


def selection():
    value = image_release()
    for step in STEPS:
        job = yaml.safe_load(
            (Path(__file__).parents[2] / f"release/preparation/{step}.yaml").read_text()
        )
        value.native.append(
            Record("named-preparation", value.revision, "preparation", NS, job)
        )
    for name in ("perfeng-checkout-439-keycloak-db", "perfeng-postgres-auth"):
        value.deliveries["inputs"].append(input_row(name, "Secret", "Database"))
    # The bootstrap Secret is due at preparation even though these Jobs do not consume it.
    value.deliveries["inputs"].append(
        input_row("perfeng-s3-auth", "Secret", "Storage and Operations")
    )
    bucket = yaml.safe_load(
        (Path(__file__).parents[2] / "release/preparation/bucket.yaml").read_text()
    )
    pod = bucket["spec"]["template"]["spec"]
    pod["volumes"] = pod["volumes"][1:]
    pod["containers"][0]["volumeMounts"] = pod["containers"][0]["volumeMounts"][1:]
    value.native.append(
        Record("named-preparation", value.revision, "preparation", NS, bucket)
    )
    return value
