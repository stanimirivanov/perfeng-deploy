"""Offline conformance checks for the five native migration denial controls."""

from copy import deepcopy
from hashlib import sha256
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from handoff.canonical_json import encode, parse_json
from migration_ledger_model import ACTOR, defaulted_audit_request, timestamp, valid_uid
from migration_wire import NAME, NS, PATH, stored_job


def check(condition):
    if not condition:
        raise ValueError("Incomplete migration denial evidence")


CASES = ("dry-run", "foreign", "name", "spec", "withdrawn")
MESSAGE = (
    f"ValidatingAdmissionPolicy '{NAME}' with binding '{NAME}' denied request: "
    "Migration is held outside the reviewed create."
)


def digest(body):
    return "sha256:" + sha256(body.encode("ascii")).hexdigest()


def request(case, sent, preview, job):
    expected = deepcopy(job)
    if case == "name":
        name = parse_json(sent.encode())["metadata"]["name"]
        check(
            re.fullmatch(r"[a-z0-9][a-z0-9-]{0,61}[a-z0-9]", name)
            and not name.startswith(NAME)
        )
        expected["metadata"]["name"] = name
    elif case == "spec":
        expected["spec"]["backoffLimit"] = 1
    else:
        check(sent == preview["requestBody"])
    check(encode(parse_json(sent.encode())) == encode(expected))
    return expected


def decision(event, send, expected, identity):
    withdrawn = send["case"] == "withdrawn"
    uri = PATH + ("?dryRun=All" if send["case"] == "dry-run" else "")
    check(
        event["apiVersion"] == "audit.k8s.io/v1"
        and event["kind"] == "Event"
        and event["stage"] == "ResponseComplete"
        and event["verb"] == "create"
        and event["level"] == "RequestResponse"
        and event["requestURI"] == uri
        and "impersonatedUser" not in event
    )
    check(all(event["user"][k] == identity[k] for k in ("username", "uid")))
    auth = event["annotations"]
    check(auth["authorization.k8s.io/decision"] == ("forbid" if withdrawn else "allow"))
    check(
        isinstance(auth["authorization.k8s.io/reason"], str)
        and auth["authorization.k8s.io/reason"].strip()
    )
    code, reason = (403, "Forbidden") if withdrawn else (422, "Invalid")
    check(send["code"] == code)
    status = event["responseStatus"]
    check(status["code"] == code and status["reason"] == reason)
    if withdrawn and "responseObject" in event:
        check(
            event["responseObject"]["code"] == code
            and event["responseObject"]["reason"] == reason
        )
    if not withdrawn:
        response = event["responseObject"]
        check(
            response["code"] == code
            and response["reason"] == reason
            and response["details"]["causes"] == [{"message": MESSAGE}]
        )
    if not withdrawn or "requestObject" in event:
        check(
            encode(event["requestObject"]) == encode(defaulted_audit_request(expected))
        )


def profile(resource):
    spec = deepcopy(resource["spec"])
    if "matchConstraints" in spec:
        constraints = spec["matchConstraints"]
        if constraints.get("matchPolicy") == "Equivalent":
            del constraints["matchPolicy"]
        for key in ("namespaceSelector", "objectSelector"):
            if constraints.get(key) == {}:
                del constraints[key]
        for rule in constraints["resourceRules"]:
            if rule.get("scope") == "*":
                del rule["scope"]
    return spec


def guards(preview, window):
    policy, binding = preview["admission"]
    check(
        policy["kind"] == "ValidatingAdmissionPolicy"
        and policy["spec"]["failurePolicy"] == "Fail"
    )
    check(
        policy["metadata"]["annotations"]["perfeng.io/request-digest"]
        == preview["requestDigest"]
    )
    check(
        binding["kind"] == "ValidatingAdmissionPolicyBinding"
        and binding["spec"] == dict(policyName=NAME, validationActions=["Deny"])
    )
    for wanted, before, after in zip(
        preview["admission"], window["before"], window["after"], strict=True
    ):
        for live in (before, after):
            meta = live["metadata"]
            check(
                live["apiVersion"]
                == wanted["apiVersion"]
                == "admissionregistration.k8s.io/v1"
                and live["kind"] == wanted["kind"]
                and meta["name"] == wanted["metadata"]["name"] == NAME
            )
            check(
                valid_uid(meta["uid"])
                and meta["resourceVersion"]
                and not meta.get("deletionTimestamp")
            )
            check(
                meta.get("annotations") == wanted["metadata"].get("annotations")
                and encode(profile(live)) == encode(profile(wanted))
            )
            if wanted is policy:
                status = live["status"]
                check(
                    status["observedGeneration"] == meta["generation"]
                    and not status["typeChecking"].get("expressionWarnings")
                )
        check(
            all(
                before["metadata"][key] == after["metadata"][key]
                for key in ("uid", "resourceVersion", "generation")
            )
        )


def read_window(directory, filename):
    """Compare private captures only with a separately supplied owner record."""
    approval = Path(os.environ["PERFENG_MIGRATION120_APPROVAL"]).resolve(strict=True)
    check(not approval.is_relative_to(directory.resolve()))
    window = parse_json((directory / filename).read_bytes())
    check("approval" not in window)
    window["approval"] = parse_json(approval.read_bytes())
    return window


def check_scope(window, writer):
    approval = window["approval"]
    check(isinstance(approval["reference"], str) and approval["reference"].strip())
    check(approval["writer"] == writer)
    check(
        all(
            approval[k] == window[k]
            for k in (
                "targetUid",
                "endpoint",
                "caDigest",
                "version",
                "namespaceUid",
                "replicas",
                "grantUid",
            )
        )
    )
    endpoint = urlsplit(window["endpoint"])
    check(
        endpoint.scheme == "https"
        and endpoint.hostname
        and (endpoint.port is None or endpoint.port > 0)
        and endpoint.username is None
        and not endpoint.query
        and not endpoint.fragment
    )
    check(re.fullmatch(r"sha256:[0-9a-f]{64}", window["caDigest"]))
    replicas = window["replicas"]
    check(
        isinstance(replicas, list)
        and replicas
        and len(set(replicas)) == len(replicas)
        and all(isinstance(name, str) and name.strip() for name in replicas)
    )
    check(valid_uid(window["grantUid"]))
    check(
        timestamp(approval["startsAt"])
        <= timestamp(window["sends"][0]["sentAt"])
        < timestamp(window["drained"])
        < timestamp(approval["expiresAt"])
    )


def check_reviews(replicas, reviews, writer, *, allowed):
    check(set(replicas) == set(reviews))
    for result in reviews.values():
        status = result["status"]
        check(status["allowed"] is allowed and not status.get("evaluationError"))
        check(not allowed or status.get("denied", False) is False)
        check(
            result["user"] == writer
            and result["resourceAttributes"]
            == dict(
                namespace=NS,
                group="batch",
                version="v1",
                resource="jobs",
                verb="create",
            )
        )
        yield timestamp(result["observedAt"])


def withdrawal(window, writer, previous, sent):
    paused, withdrawn, denied = (
        timestamp(window[k]) for k in ("paused", "withdrawn", "denied")
    )
    check(previous < paused < withdrawn < denied < sent)
    for observed in check_reviews(
        window["replicas"], window["beforeReviews"], writer, allowed=True
    ):
        check(previous < observed < paused)
    for observed in check_reviews(
        window["replicas"], window["reviews"], writer, allowed=False
    ):
        check(withdrawn < observed <= denied)


def completeness(window):
    check(window["inFlight"] == [])
    check(
        all(
            window[key] is True
            for key in ("auditComplete", "watchComplete", "databaseComplete")
        )
    )


def reviewed_request(preview, window):
    check(preview and window)
    job = parse_json(preview["requestBody"].encode())
    metadata = job["metadata"]
    (owner,) = metadata["ownerReferences"]
    check(
        re.fullmatch(r"v1[.]35[.][0-9]+", window["version"])
        and valid_uid(window["namespaceUid"])
    )
    check(
        job["apiVersion"] == "batch/v1"
        and job["kind"] == "Job"
        and metadata["name"] == NAME
        and metadata["namespace"] == NS
    )
    check(
        encode(job["spec"]["backoffLimit"]) == encode(0)
        and digest(preview["requestBody"]) == preview["requestDigest"]
    )
    check(
        valid_uid(owner["uid"])
        and owner
        == dict(
            apiVersion="v1",
            kind="ServiceAccount",
            name="checkout-migration-creator",
            uid=owner["uid"],
        )
    )
    check(
        valid_uid(window["targetUid"])
        and window["targetUid"]
        == preview["target-uid"]
        == metadata["annotations"]["perfeng.io/target-uid"]
    )
    check(preview["descriptor"] == metadata["annotations"]["perfeng.io/descriptor"])
    guards(preview, window)
    writer = dict(username=ACTOR, uid=owner["uid"])
    approval = window["approval"]
    check(approval["previewDigest"] == "sha256:" + sha256(encode(preview)).hexdigest())
    check_scope(window, writer)
    for pin, live in zip(approval["guards"], window["before"], strict=True):
        check(all(pin[k] == live["metadata"][k] for k in ("uid", "resourceVersion")))
    return job, writer


def review(preview, window):
    """Check a complete owner-provided window. Never issue or authorize requests."""
    job, writer = reviewed_request(preview, window)
    foreign = window["foreign"]
    check(
        foreign["username"]
        and foreign["username"] != ACTOR
        and valid_uid(foreign["uid"])
        and foreign["uid"] != writer["uid"]
    )
    check(window["approval"]["foreign"] == foreign)
    check(window["approval"]["control"] == "denials")
    completeness(window)
    check(all(window[key] == [] for key in ("jobs", "pods", "effects")))
    events = {event["auditID"]: event for event in window["events"]}
    check(len(events) == len(window["events"]) == len(CASES))
    rows = []
    previous = None
    for case, send in zip(CASES, window["sends"], strict=True):
        check(send["case"] == case and valid_uid(send["auditID"]))
        event = events.pop(send["auditID"], None)
        check(event is not None)
        sent = timestamp(send["sentAt"])
        if case == "withdrawn":
            withdrawal(window, writer, previous, sent)
        check(previous is None or previous < sent)
        previous = timestamp(event["stageTimestamp"])
        check(
            sent
            <= timestamp(event["requestReceivedTimestamp"])
            <= previous
            < timestamp(window["drained"])
        )
        expected = request(case, send["body"], preview, job)
        decision(event, send, expected, foreign if case == "foreign" else writer)
        rows.append(
            dict(
                case=case,
                sentAt=sent.isoformat(),
                completedAt=previous.isoformat(),
                auditID=send["auditID"],
                digest=digest(send["body"]),
                code=send["code"],
            )
        )
    counts = {key: len(window[key]) for key in ("jobs", "pods", "effects")}
    counts.update(
        requests=len(rows),
        policyDenials=sum(r["code"] == 422 for r in rows),
        rbacDenials=sum(r["code"] == 403 for r in rows),
    )
    return dict(
        counts=counts,
        replicasChecked=len(window["replicas"]),
        withdrawal={
            key: timestamp(window[key]).isoformat()
            for key in ("paused", "withdrawn", "denied", "drained")
        },
        requests=rows,
        previewDigest=window["approval"]["previewDigest"],
        version=window["version"],
    )


def accepted(preview, window, event, live, proof):
    """Join the separately approved single send to the #21 audit and DBA replay."""
    job, writer = reviewed_request(preview, window)
    completeness(window)
    pod_uid = proof["pod"]["uid"]
    xid = proof["after"]["transaction"]["xid"]
    (send,) = window["sends"]
    check(window["events"] == [event])
    check(window["approval"]["control"] == "positive")
    check(
        send["auditID"] == event["auditID"] and send["body"] == preview["requestBody"]
    )
    check(send["code"] == event["responseStatus"]["code"] == 201)
    check(event["annotations"]["authorization.k8s.io/decision"] == "allow")
    check(all(event["user"][k] == writer[k] for k in writer))
    check(
        timestamp(send["sentAt"])
        <= timestamp(event["requestReceivedTimestamp"])
        <= timestamp(event["stageTimestamp"])
        < timestamp(window["drained"])
    )
    response = event["responseObject"]
    uid = response["metadata"]["uid"]
    check(
        valid_uid(uid)
        and window["jobs"] == [uid]
        and window["pods"] == [pod_uid]
        and window["effects"] == [xid]
    )
    expected = stored_job(job, uid)["spec"]
    for observed in (response, live):
        check(observed["metadata"].get("uid") == uid)
        check(all(observed["metadata"].get(k) == v for k, v in job["metadata"].items()))
        spec = deepcopy(observed["spec"])
        spec["template"]["metadata"].setdefault("creationTimestamp", None)
        check(encode(spec) == encode(expected))
