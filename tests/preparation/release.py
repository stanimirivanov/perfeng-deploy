"""Retain both executable steps and all due input consumers in a signed fixture."""

from pathlib import Path
import yaml
from activation.stage import input_row
from installer.reader import installation_release, NS
from handoff.models import Record

STEPS = ("database-roles", "keycloak-database")


def selection():
    value = installation_release()
    # The bootstrap Secret is due at preparation even though these Jobs do not consume it.
    value.deliveries["inputs"].append(
        input_row(
            "perfeng-s3-auth",
            "Secret",
            "Storage and Operations",
            source="external",
            stage="preparation",
        )
    )
    # These later Jobs supply consumer bindings only. Omit the internally
    # produced script mount, keeping every external reference from the release.
    directory = Path(__file__).parents[2] / "release/preparation"
    for step in ("bucket", "runtime-grants", "schema-qualification"):
        job = yaml.safe_load((directory / f"{step}.yaml").read_text())
        pod = job["spec"]["template"]["spec"]
        script = "release-scripts" if step == "bucket" else "sql"
        pod["volumes"] = [v for v in pod["volumes"] if v["name"] != script]
        container = pod["containers"][0]
        container["volumeMounts"] = [
            m for m in container["volumeMounts"] if m["name"] != script
        ]
        value.native.append(
            Record("named-preparation", value.revision, "preparation", NS, job)
        )
    return value
