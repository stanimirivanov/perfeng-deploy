"""Select the retained migration and compare its Kubernetes v1.35 Job image."""

from copy import deepcopy
import re

from ._root_create import valid_uid
from ._root_preview import Doc, byte_digest
from ._validation import mapping, objects, require
from .canonical_json import encode, parse_json
from .delivery.checkout import ApprovedCheckout

NAMESPACE = "perf-platform"
NAME = "perfeng-checkout-439-migration"
STAGE = "preparation"
ACCOUNT = "checkout-migration-creator"
ACTOR = f"system:serviceaccount:{NAMESPACE}:{ACCOUNT}"
IMAGE = re.compile(r"ghcr\.io/stanimirivanov/perfeng-control-plane@sha256:[0-9a-f]{64}")


def retained_job(checked: ApprovedCheckout) -> tuple[Doc, str]:
    """Select the single migration template from descriptor-verified bytes."""
    jobs = []
    for row in checked.index["members"]:
        if row["artifact"] != "installer":
            continue
        body = checked.members[row["path"]]
        job = parse_json(body)
        if job["metadata"].get("generateName") == NAME + "-":
            require(
                row["stage"] == STAGE
                and row["namespace"] == NAMESPACE
                and job["kind"] == "Job"
                and job["apiVersion"] == "batch/v1",
                "retained migration has the wrong stage, namespace or kind",
            )
            jobs.append((job, byte_digest(body)))
    require(len(jobs) == 1, "expected exactly one retained migration member")
    job, digest = jobs[0]
    check_image(checked, job)
    return job, digest


def check_image(checked: ApprovedCheckout, job: Doc) -> None:
    containers = objects(
        job["spec"]["template"]["spec"].get("containers"), "migration containers"
    )
    revision = mapping(job["metadata"].get("annotations"), "migration annotations").get(
        "perfeng.io/source-revision"
    )
    image = containers[0].get("image") if len(containers) == 1 else None
    require(
        isinstance(image, str)
        and IMAGE.fullmatch(image)
        and containers[0].get("name") == "migrate"
        and isinstance(revision, str)
        and re.fullmatch(r"[a-f0-9]{40}", revision)
        and server_images(checked) == [image],
        "retained migration image or revision differs from the selected Control Plane",
    )


def server_images(checked: ApprovedCheckout) -> list[str]:
    images: list[str] = []
    for row in checked.index["members"]:
        if row["artifact"] != "workload" or row["namespace"] != NAMESPACE:
            continue
        obj = parse_json(checked.members[row["path"]])
        if (
            obj["kind"] == "Deployment"
            and obj["metadata"].get("name") == "control-plane"
        ):
            images.extend(
                c["image"]
                for c in obj["spec"]["template"]["spec"]["containers"]
                if c.get("name") == "control-plane"
            )
    return images


def request_job(template: Doc, owner: Doc, scope: Doc) -> Doc:
    """Assign the reserved name and bind the chosen attempt without editing the Pod."""
    job = deepcopy(template)
    metadata = job["metadata"]
    require(
        set(metadata) <= {"generateName", "namespace", "labels", "annotations"}
        and set(job) == {"apiVersion", "kind", "metadata", "spec"}
        and not {"selector", "ttlSecondsAfterFinished", "managedBy"}
        & job["spec"].keys()
        and job["spec"].get("manualSelector", False) is False
        and job["spec"].get("suspend", False) is False
        and job["spec"].get("parallelism", 1) == 1
        and job["spec"].get("completions", 1) == 1
        and job["spec"].get("backoffLimit") == 0,
        "retained migration declares unsupported lifecycle or ownership",
    )
    del metadata["generateName"]
    metadata.update(name=NAME, ownerReferences=[owner])
    metadata["annotations"].update(
        {"perfeng.io/" + key: value for key, value in scope.items()}
    )
    return job


def defaulted_spec(job: Doc, uid: str) -> Doc:
    """Project the pinned Job API defaults and its generated selector and labels."""
    spec: Doc = deepcopy(job["spec"])
    for key, value in {
        "completions": 1,
        "parallelism": 1,
        "completionMode": "NonIndexed",
        "manualSelector": False,
        "suspend": False,
        "podReplacementPolicy": "TerminatingOrFailed",
    }.items():
        spec.setdefault(key, value)
    spec["selector"] = {"matchLabels": {"batch.kubernetes.io/controller-uid": uid}}
    template = spec["template"]
    template["metadata"].setdefault("creationTimestamp", None)
    template["metadata"]["labels"].update(
        controller_labels(uid, job["metadata"]["name"])
    )
    pod = template["spec"]
    for key, value in {
        "dnsPolicy": "ClusterFirst",
        "schedulerName": "default-scheduler",
        "terminationGracePeriodSeconds": 30,
        "serviceAccount": pod.get("serviceAccountName"),
    }.items():
        pod.setdefault(key, value)
    container = pod["containers"][0]
    container.setdefault("terminationMessagePath", "/dev/termination-log")
    container.setdefault("terminationMessagePolicy", "File")
    for volume in pod.get("volumes", []):
        if "configMap" in volume:
            volume["configMap"].setdefault("defaultMode", 420)
    return spec


def controller_labels(uid: str, name: str = NAME) -> dict[str, str]:
    """Name fields generated by the Job strategy, including legacy label aliases."""
    return {
        "controller-uid": uid,
        "batch.kubernetes.io/controller-uid": uid,
        "job-name": name,
        "batch.kubernetes.io/job-name": name,
    }


def matches_stored_spec(live: Doc, desired: Doc, uid: str) -> bool:
    """Compare the complete spec across the two encodings of an unset Pod timestamp."""
    expected = defaulted_spec(desired, uid)
    observed = encode(live.get("spec"))
    if observed == encode(expected):
        return True
    metadata = expected["template"]["metadata"]
    if metadata.get("creationTimestamp") is not None:
        return False
    del metadata["creationTimestamp"]
    return observed == encode(expected)


def job_uid(live: Doc, desired: Doc) -> str:
    """Require the original owner binding and only the pinned API defaults."""
    metadata = mapping(live.get("metadata"), "live Job metadata")
    uid = metadata.get("uid")
    require(valid_uid(uid), "migration Job UID unavailable")
    assert isinstance(uid, str)  # noqa: S101 -- valid_uid checked above
    observed = {
        key: value
        for key, value in metadata.items()
        if key
        not in {
            "uid",
            "resourceVersion",
            "generation",
            "creationTimestamp",
            "managedFields",
        }
    }
    require(
        live.get("apiVersion") == "batch/v1"
        and encode(observed) == encode(desired["metadata"])
        and matches_stored_spec(live, desired, uid),
        "migration Job ownership, request or API defaults differ; hold",
    )
    return uid
