"""Native admission and recovery on disposable kind."""

import json
import os
from pathlib import Path
import pytest
from .server_input import (
    setup,
    request,
    check_denials,
    observe,
    paused_writer,
    lose_acknowledgement,
    secret_creates,
    reconcile,
    withdraw,
    NS,
)

pytestmark = pytest.mark.integration


def test_disposable_first_create(e3_lab, tmp_path):
    target, tools = e3_lab
    writer, control, observer, attempt = setup(target, tmp_path)
    body = request(attempt)
    check_denials(writer, control, body)
    assert observe(observer) is None
    assert not target.run(
        "-n", NS, "get", "secret", "e3-unselected", "--ignore-not-found", "-o", "name"
    ).stdout
    with paused_writer(writer) as paused:
        # The transport witness captures only the 201 identity; the recovering
        # client gets no create response and has no access to the writer config.
        witness = lose_acknowledgement(writer, body)
        metadata = observe(observer)
        audit = secret_creates(target, tools)
        recovered = reconcile(metadata, audit, attempt)
        assert recovered and list(recovered) == witness
        assert reconcile(metadata, [], attempt) is None
        assert reconcile(metadata, audit, {**attempt, "attempt": "foreign"}) is None
        withdraw(target, writer, paused, body)
    final = secret_creates(target, tools)
    codes = [e["responseStatus"]["code"] for e in final]
    assert codes[:3] == [422, 422, 201] and codes[3:] in ([403, 403], [409, 403])
    paused_event = final[3]
    assert paused_event["user"]["uid"] == attempt["actorUID"]
    if codes[3] == 409:
        assert paused_event["annotations"]["authorization.k8s.io/decision"] == "allow"
    else:
        assert paused_event["annotations"]["authorization.k8s.io/decision"] == "forbid"
    assert final[-1]["annotations"]["authorization.k8s.io/decision"] == "forbid"
    assert final[-1]["user"]["uid"] == attempt["actorUID"]
    assert reconcile(observe(observer), final, attempt) == recovered
    receipt = dict(
        handover="hold",
        clusterUid=target.cluster_uid(),
        attempt=attempt["attempt"],
        writerUid=attempt["actorUID"],
        secretUid=recovered[0],
        resourceVersion=recovered[1],
        requests=[
            dict(
                auditID=e["auditID"],
                name=e["objectRef"].get("name"),
                code=e["responseStatus"]["code"],
            )
            for e in final
        ],
    )
    (Path(os.environ["PERFENG_E3_LAB"]) / "readback.json").write_text(
        json.dumps(receipt, indent=2)
    )
