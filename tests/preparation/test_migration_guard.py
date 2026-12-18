"""Replay the private #120 denial window without any target access."""

from copy import deepcopy
import json
from hashlib import sha256
import os
from pathlib import Path

import pytest

from handoff.canonical_json import encode, parse_json
from migration_wire import NAME, NS, PATH, WRITER, job_create_event, stored_job
from preparation.migration_guard import accepted, read_window, review


@pytest.mark.integration
def test_native_migration_denials():
    directory = os.getenv("PERFENG_MIGRATION120_EVIDENCE")
    if not directory:
        pytest.skip("requires separately authorized disposable admission evidence")
    root = Path(directory)
    try:
        report = review(
            parse_json((root / "final-preview.json").read_bytes()),
            read_window(root, "denials.json"),
        )
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
        pytest.fail(
            "Migration admission unverified. Keep dispatch held and review private evidence.",
            pytrace=False,
        )
    print(json.dumps(report, sort_keys=True))  # noqa: T201 -- sanitized rehearsal evidence


def test_absent_window_cannot_prove_denial():
    with pytest.raises(ValueError):
        review({}, {})


def body(job):
    return json.dumps(job, sort_keys=True, separators=(",", ":")) + "\n"


def digest(data):
    return "sha256:" + sha256(data.encode()).hexdigest()


def instant(second):
    return f"2026-01-01T00:00:{second:02d}Z"


@pytest.fixture
def capture():
    job = dict(
        apiVersion="batch/v1",
        kind="Job",
        metadata=dict(
            name=NAME,
            namespace=NS,
            ownerReferences=[
                dict(
                    apiVersion="v1",
                    kind="ServiceAccount",
                    name="checkout-migration-creator",
                    uid=WRITER["uid"],
                )
            ],
            annotations={
                "perfeng.io/target-uid": "cluster",
                "perfeng.io/descriptor": "release",
            },
        ),
        spec=dict(
            backoffLimit=0,
            template=dict(
                metadata=dict(labels={}),
                spec=dict(
                    serviceAccountName="default",
                    containers=[{}],
                    volumes=[dict(configMap={})],
                ),
            ),
        ),
    )
    policy = dict(
        apiVersion="admissionregistration.k8s.io/v1",
        kind="ValidatingAdmissionPolicy",
        metadata=dict(
            name=NAME, annotations={"perfeng.io/request-digest": digest(body(job))}
        ),
        spec=dict(failurePolicy="Fail", validations=[dict(expression="synthetic")]),
    )
    binding = dict(
        apiVersion=policy["apiVersion"],
        kind="ValidatingAdmissionPolicyBinding",
        metadata=dict(name=NAME),
        spec=dict(policyName=NAME, validationActions=["Deny"]),
    )
    preview = {
        "target-uid": "cluster",
        "descriptor": "release",
        "requestBody": body(job),
        "requestDigest": digest(body(job)),
        "admission": [policy, binding],
    }
    guards = deepcopy(preview["admission"])
    for i, guard in enumerate(guards):
        guard["metadata"].update(uid=f"guard-{i}", generation=1, resourceVersion="9")
    guards[0]["status"] = dict(observedGeneration=1, typeChecking={})
    foreign = dict(
        username="system:serviceaccount:perf-platform:foreign", uid="foreign"
    )
    window = dict(
        version="v1.35.0",
        targetUid="cluster",
        endpoint="https://api.disposable.invalid:6443",
        caDigest="sha256:" + "a" * 64,
        namespaceUid="namespace",
        foreign=foreign,
        before=guards,
        after=deepcopy(guards),
        sends=[],
        events=[],
        paused=instant(40),
        withdrawn=instant(41),
        denied=instant(42),
        drained=instant(55),
        replicas=["api-1"],
        reviews={
            "api-1": dict(
                user=WRITER,
                observedAt=instant(42),
                resourceAttributes=dict(
                    namespace=NS,
                    group="batch",
                    version="v1",
                    resource="jobs",
                    verb="create",
                ),
                status=dict(allowed=False),
            )
        },
        grantUid="original-grant",
        auditComplete=True,
        watchComplete=True,
        databaseComplete=True,
        jobs=[],
        pods=[],
        effects=[],
        inFlight=[],
    )
    window["replicas"].append("api-2")
    window["reviews"]["api-2"] = deepcopy(window["reviews"]["api-1"])
    window["beforeReviews"] = deepcopy(window["reviews"])
    for result in window["beforeReviews"].values():
        result.update(observedAt=instant(38), status=dict(allowed=True))
    for i, case in enumerate(("dry-run", "foreign", "name", "spec", "withdrawn")):
        sent = deepcopy(job)
        if case == "name":
            sent["metadata"]["name"] = "other-job"
        if case == "spec":
            sent["spec"]["backoffLimit"] = 1
        event = job_create_event(sent, stored_job(sent), foreign if i == 1 else WRITER)
        status = dict(
            code=422,
            reason="Invalid",
            details=dict(
                causes=[
                    dict(
                        message=f"ValidatingAdmissionPolicy '{NAME}' with binding '{NAME}' denied request: Migration is held outside the reviewed create."
                    )
                ]
            ),
        )
        if i == 4:
            status = dict(code=403, reason="Forbidden")
            del event["requestObject"]
        event.update(
            auditID=f"event-{i}",
            requestURI=PATH if i else PATH + "?dryRun=All",
            requestReceivedTimestamp=instant(i * 10 + 5),
            stageTimestamp=instant(i * 10 + 6),
            annotations={
                "authorization.k8s.io/decision": "forbid" if i == 4 else "allow",
                "authorization.k8s.io/reason": "RBAC",
            },
            responseStatus=status,
            responseObject=deepcopy(status),
        )
        window["events"].append(event)
        window["sends"].append(
            dict(
                case=case,
                auditID=event["auditID"],
                body=body(sent),
                code=status["code"],
                sentAt=instant(i * 10 + 4),
            )
        )
    window["approval"] = dict(
        control="denials",
        reference="private-approval",
        startsAt="2025-12-31T23:59:58Z",
        expiresAt=instant(56),
        targetUid="cluster",
        endpoint=window["endpoint"],
        caDigest=window["caDigest"],
        writer=deepcopy(WRITER),
        previewDigest="sha256:" + sha256(encode(preview)).hexdigest(),
        version="v1.35.0",
        namespaceUid="namespace",
        foreign=deepcopy(foreign),
        replicas=["api-1", "api-2"],
        grantUid="original-grant",
        guards=[
            dict(uid="guard-0", resourceVersion="9"),
            dict(uid="guard-1", resourceVersion="9"),
        ],
    )
    return preview, window


def test_five_denials_are_separate_from_effects(capture):
    report = review(*capture)
    assert report["counts"] == dict(
        requests=5, policyDenials=4, rbacDenials=1, jobs=0, pods=0, effects=0
    )
    assert len({row["digest"] for row in report["requests"]}) == 3
    assert report["replicasChecked"] == 2
    assert report["withdrawal"] == {
        key: instant(second).replace("Z", "+00:00")
        for key, second in (
            ("paused", 40),
            ("withdrawn", 41),
            ("denied", 42),
            ("drained", 55),
        )
    }
    for private in (
        "system:serviceaccount",
        "private-approval",
        "api.disposable.invalid",
        "original-grant",
        "api-1",
    ):
        assert private not in json.dumps(report)


@pytest.mark.parametrize(
    "change",
    [
        lambda w: w["events"].pop(),
        lambda w: w["events"].append(w["events"][0]),
        lambda w: w["sends"].append(w["sends"][0]),
        lambda w: w["events"][1].update(user=WRITER),
        lambda w: w["events"][2]["requestObject"]["metadata"].update(name=NAME),
        lambda w: w["events"][3]["requestObject"]["spec"].update(backoffLimit=0),
        lambda w: w["events"][1].update(requestURI=PATH + "?dryRun=All"),
        lambda w: w["events"][1]["responseObject"]["details"].update(
            causes=[dict(message="quota")]
        ),
        lambda w: w["events"][1]["responseStatus"].update(code=409),
        lambda w: w["events"][4]["responseStatus"].update(code=401),
        lambda w: w["events"][4]["annotations"].update(
            {"authorization.k8s.io/decision": "allow"}
        ),
        lambda w: w["events"][4].update(stage="RequestReceived"),
        lambda w: w["sends"][4].update(sentAt=instant(41)),
        lambda w: w["sends"][4].update(body=w["sends"][2]["body"]),
        lambda w: w["replicas"].append("api-2"),
        lambda w: w["reviews"]["api-1"]["status"].update(allowed=True),
        lambda w: w["reviews"]["api-1"].update(user=w["foreign"]),
        lambda w: w["reviews"]["api-1"].update(observedAt=instant(40)),
        lambda w: w["reviews"]["api-1"]["resourceAttributes"].update(verb="get"),
        lambda w: w["approval"].update(previewDigest="other"),
        lambda w: w["approval"]["guards"][0].update(uid="other"),
        lambda w: w.update(drained=instant(46)),
        lambda w: w.update(targetUid="other"),
        lambda w: w.update(version="v1.36.0"),
        lambda w: w["after"][1]["metadata"].update(uid="replacement"),
        lambda w: w["before"][0]["spec"].update(failurePolicy="Ignore"),
        lambda w: w.update(databaseComplete=False),
        lambda w: w.update(watchComplete=False),
        lambda w: w.update(auditComplete=False),
        lambda w: w["jobs"].append("transient"),
        lambda w: w["pods"].append("transient"),
        lambda w: w["effects"].append("schema"),
        lambda w: w["inFlight"].append("unknown"),
    ],
)
def test_unverified_window_holds(capture, change):
    preview, window = capture
    change(window)
    with pytest.raises(ValueError):
        review(preview, window)


def test_allowed_create_requires_original_defaulted_job(capture):

    preview, window = capture
    job = json.loads(preview["requestBody"])
    live = stored_job(job)
    event = job_create_event(job, live, WRITER)
    event["annotations"] = {"authorization.k8s.io/decision": "allow"}
    window["approval"]["control"] = "positive"
    proof = dict(pod=dict(uid="pod"), after=dict(transaction=dict(xid="401")))
    window.update(
        events=[event],
        sends=[
            dict(
                auditID=event["auditID"],
                body=body(job),
                code=201,
                sentAt="2025-12-31T23:59:59Z",
            )
        ],
        jobs=[live["metadata"]["uid"]],
        pods=["pod"],
        effects=["401"],
    )
    accepted(preview, window, event, live, proof)
    with pytest.raises(ValueError):
        accepted(preview, dict(window, events=[event, event]), event, live, proof)
    for sent_at in (instant(1), "2025-12-31T23:59:57Z"):
        with pytest.raises(ValueError):
            accepted(
                preview,
                dict(window, sends=[dict(window["sends"][0], sentAt=sent_at)]),
                event,
                live,
                proof,
            )
    for field in ("uid", "ownerReferences"):
        changed = deepcopy(live)
        del changed["metadata"][field]
        with pytest.raises(ValueError):
            accepted(preview, window, event, changed, proof)
    live["spec"]["parallelism"] = 2
    with pytest.raises(ValueError):
        accepted(preview, window, event, live, proof)


@pytest.mark.parametrize(
    "change",
    [
        lambda w: w["approval"].update(reference=" "),
        lambda w: w["approval"].update(startsAt=instant(5)),
        lambda w: w["approval"].update(expiresAt=instant(55)),
        lambda w: w["approval"].update(targetUid="other"),
        lambda w: w["approval"].update(writer=w["foreign"]),
        lambda w: w.update(endpoint="https://other.invalid"),
        lambda w: w.update(caDigest="sha256:" + "b" * 64),
        lambda w: w["beforeReviews"].pop("api-2"),
        lambda w: w["reviews"].pop("api-2"),
        lambda w: w["beforeReviews"]["api-1"].update(observedAt=instant(40)),
        lambda w: w["beforeReviews"]["api-1"].update(observedAt=instant(35)),
        lambda w: w["beforeReviews"]["api-1"].update(user=w["foreign"]),
        lambda w: w["beforeReviews"]["api-2"]["status"].update(allowed=False),
        lambda w: w["beforeReviews"]["api-2"]["status"].update(denied=True),
        lambda w: w["beforeReviews"]["api-2"]["status"].update(
            evaluationError="unknown"
        ),
        lambda w: w["reviews"]["api-2"]["status"].update(evaluationError="unknown"),
        lambda w: w["beforeReviews"]["api-2"]["resourceAttributes"].update(
            namespace="other"
        ),
        lambda w: w["events"][-1]["responseObject"].update(code=201),
    ],
)
def test_unverified_scope_or_access_transition_holds(capture, change):
    preview, window = capture
    change(window)
    with pytest.raises(ValueError):
        review(preview, window)


def test_private_replay_requires_separate_approval(capture, tmp_path, monkeypatch):
    preview, window = capture
    root = tmp_path / "capture"
    root.mkdir()
    path = root / "denials.json"
    path.write_bytes(encode(window))
    approval = tmp_path / "approval.json"
    approval.write_bytes(encode(window.pop("approval")))
    monkeypatch.setenv("PERFENG_MIGRATION120_APPROVAL", str(approval))
    with pytest.raises(ValueError):
        read_window(root, path.name)
    path.write_bytes(encode(window))
    assert review(preview, read_window(root, path.name))["counts"]["requests"] == 5
    approval.rename(root / "approval.json")
    monkeypatch.setenv("PERFENG_MIGRATION120_APPROVAL", str(root / "approval.json"))
    with pytest.raises(ValueError):
        read_window(root, path.name)
