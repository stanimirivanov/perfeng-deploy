"""Check the installed preparation obligations against the maintained release."""

from functools import cache
import json
import os
import subprocess
from tempfile import TemporaryDirectory
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from handoff import publish, verify
from activation.stage import enroll_keys, install_claim, scope_uri
from installer.laptop import exercise
from installer.reader import NAME, NS

DATABASE = "perfeng-control-plane-database"
KEYCLOAK = "perfeng-checkout-439-keycloak-db"
CA = "perfeng-checkout-439-postgres-ca"
BOOTSTRAP = "perfeng-s3-auth"
PREPARATION = {DATABASE, KEYCLOAK, CA, NAME, BOOTSTRAP}


@cache
def maintained_inputs():
    """Render the checked-out release once, outside the synthetic laptop."""
    revision = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], text=True, timeout=10
    ).strip()
    with TemporaryDirectory() as directory:
        output = Path(directory) / "release"
        digest = publish(
            Path.cwd(),
            revision,
            Path(os.environ["PERFENG_SOURCES"]),
            output,
            os.environ,
        )
        return verify(output, digest)["requirements"]


def check_worklist(rows, stage, requirements):
    """Compare only due consumers. Leave the signed worklist and its digest intact."""
    due = {"foundations"} if stage == "foundations" else {"foundations", "preparation"}

    def obligations(inputs, *, maintained):
        result = []
        for item in inputs:
            if item["stage"] not in due:
                continue
            row = item.copy()
            del row["procedure"]
            # The signed laptop graph pins every component to its single test revision.
            row["consumers"] = [
                dict(c, revision="a" * 40) if maintained else c
                for c in item["consumers"]
                if c["stage"] in due
            ]
            result.append(row)
        return sorted(result, key=lambda row: row["name"])

    actual = [r["requirement"] for r in rows]
    assert obligations(actual, maintained=False) == obligations(
        requirements, maintained=True
    ), stage


def reviewed_owners(rows):
    """Compare the complete due inventory before enrolling any synthetic owner."""
    contract = json.loads(Path("release/delivery.json").read_bytes())["inputs"]
    selected = [
        r
        for r in contract
        if r["namespace"] == NS and r["stage"] in ("foundations", "preparation")
    ]
    assert {r["name"] for r in selected} == set(rows), (
        "worklist differs from maintained due inputs"
    )
    assert {r["name"] for r in selected if r["stage"] == "preparation"} == PREPARATION
    for expected in selected:
        actual = rows[expected["name"]]["requirement"]
        for field in ("namespace", "kind", "role", "stage", "source"):
            assert actual[field] == expected[field], (expected["name"], field)
    bootstrap = rows[BOOTSTRAP]["requirement"]
    assert bootstrap["keys"] == ["access-key", "secret-key"]
    assert not bootstrap["optional"] and not bootstrap["wholeObject"]
    assert bootstrap["consumers"] and all(
        c["kind"] == "Job"
        and c["name"] == "perfeng-checkout-439-bucket-"
        and c["stage"] == "preparation"
        for c in bootstrap["consumers"]
    )
    return {r["name"]: r["role"] for r in selected}


def enroll(w, rows):
    w.rows = rows
    w.owners = reviewed_owners(rows)
    w.keys = {
        scope_uri([w.api.cluster_uid, role]): ec.generate_private_key(ec.SECP256R1())
        for role in set(w.owners.values())
    }
    assert w.issuer not in w.keys
    w.keys[w.issuer] = w.key
    enroll_keys(
        w.enrollment,
        [(dict(evidenceJWT=dict(iss=i)), key) for i, key in w.keys.items()],
    )


def attest(w, row, stage):
    req = row["requirement"]
    name = req["name"]
    identity = dict(uid=w.api.objects[name][1], resourceVersion=w.api.versions[name])
    consumers = [
        c
        for c in req["consumers"]
        if c["stage"] == "foundations" or stage == "preparation" and c["stage"] == stage
    ]
    scope = dict(
        schemaVersion=1,
        descriptor=w.digest,
        targetUid=w.api.cluster_uid,
        stage=stage,
        requirementDigest=row["requirementDigest"],
        object=identity,
        consumers=consumers,
    )
    issuer = scope_uri([w.api.cluster_uid, w.owners[name]])
    claims = dict(
        iss=issuer,
        aud="https://github.com/stanimirivanov/perfeng-deploy#verify-stage",
        sub=scope_uri(scope),
    )
    if "evidenceScope" in row:
        assert row["evidenceScope"] == scope
        assert row["evidenceJWT"] == claims
    install_claim(w.session, dict(row, evidenceJWT=claims), w.keys[issuer])


def check_owners(w, laptop, plan, observation, record):
    env, commands = laptop
    rows = {r["requirement"]["name"]: r for r in plan["rows"]}
    before = w.reads + len(w.api.calls)
    check_inputs(w, laptop, rows)
    check_objects(w, laptop)
    valid = json.loads(exercise(commands["stage-inputs"], w.session.parent, env))
    assert valid["eligible"] and not valid["refresh"]
    assert {
        r["requirement"]["name"]
        for r in valid["rows"]
        if r["requirement"]["stage"] == "preparation" and r["status"] == "verified"
    } == PREPARATION
    pull = w.enrollment / "cold-worker.jwt"
    original = pull.read_bytes()
    pull.unlink()
    hold(
        w,
        laptop,
        "missing_worker",
        "Infrastructure: restore the independent cold-worker",
    )
    for key in ("image", "workerUid", "cache"):
        w.sign(pull, dict(observation, **{key: "other"}))
        hold(
            w,
            laptop,
            "wrong_" + key,
            "Infrastructure cold-worker proof: owner JWT scope differs",
        )
    pull.write_bytes(
        (
            w.session / "evidence" / (rows[NAME]["requirementDigest"][7:] + ".jwt")
        ).read_bytes()
    )
    hold(
        w,
        laptop,
        "worker",
        "Infrastructure cold-worker proof: owner JWT signature is invalid or unauthorized",
    )
    pull.write_bytes(original)
    w.owner_reads = w.reads + len(w.api.calls) - before
    record("owner_control_reads", w.owner_reads)


def check_inputs(w, laptop, rows):
    env, commands = laptop
    for name, case in (
        (BOOTSTRAP, "bootstrap_issuer"),
        (DATABASE, "database_issuer"),
        (NAME, "registry_issuer"),
        (KEYCLOAK, "stale_version"),
        (CA, "missing_ca"),
    ):
        row = rows[name]
        path = w.session / "evidence" / (row["requirementDigest"][7:] + ".jwt")
        original = path.read_bytes()
        if name in (DATABASE, NAME, BOOTSTRAP):
            install_claim(w.session, row, w.key, claims={"iss": w.issuer})
            message = "owner JWT signature is invalid or unauthorized"
        elif name == KEYCLOAK:
            w.api.versions[name] = "10"
            message = "owner JWT scope differs from this release, target, stage or object version"
        else:
            path.unlink()
            message = "owner evidence unavailable; request a signed owner JWT"
        raw = exercise(
            commands["stage-inputs"], w.session.parent, env, refused="due inputs"
        )
        remedy(w, json.loads(raw), row, message)
        hold(w, laptop, case, "preparation stage inputs blocked")
        if name == KEYCLOAK:
            w.api.versions[name] = row["evidenceScope"]["object"]["resourceVersion"]
        else:
            path.write_bytes(original)


def remedy(w, report, row, message):
    assert report["refresh"] == [row["requirementDigest"]]
    (blocked,) = [r for r in report["rows"] if r["status"] == "blocked"]
    name = row["requirement"]["name"]
    assert blocked["requirement"] == row["requirement"]
    assert blocked["requirement"]["role"] == w.owners[name]
    assert blocked["evidenceJWT"]["iss"] == scope_uri(
        [w.api.cluster_uid, w.owners[name]]
    )
    assert blocked["remediation"] == message
    assert blocked["action"] == "refresh-evidence"
    assert (
        blocked["resume"]
        == "Verify the consumer privately and replace only this owner's signed assertion."
    )
    assert blocked["evidenceScope"]["object"] == dict(
        uid=w.api.objects[name][1], resourceVersion=w.api.versions[name]
    )


def hold(w, laptop, case, message):
    env, commands = laptop
    with w.measure_sql(case):
        exercise(commands["database-roles"], w.session.parent, env, refused=message)
    assert w.patches == ["e3-server-dispatch"]
    assert not w.claims["database-roles-dispatch"]["immutable"]
    assert not w.posts and not w.jobs


def check_objects(w, laptop):
    env, commands = laptop
    for label, name in zip(
        ("database", "keycloak", "trust", "registry", "bootstrap"),
        (DATABASE, KEYCLOAK, CA, NAME, BOOTSTRAP),
        strict=True,
    ):
        original = w.api.objects.pop(name)
        for action in ("owner-delivery", "refresh-evidence"):
            missing = action == "owner-delivery"
            if not missing:
                w.api.objects[name] = (original[0], "replacement")
            report = json.loads(
                exercise(
                    commands["stage-inputs"],
                    w.session.parent,
                    env,
                    refused="due inputs",
                )
            )
            (row,) = [r for r in report["rows"] if r["status"] == "blocked"]
            assert (
                row["requirement"]["name"] == name
                and row["requirement"]["role"] == w.owners[name]
            )
            assert row["action"] == action
            message = "preparation stage inputs blocked"
            if name == NAME:
                message = (
                    "Infrastructure: enroll the image pull Secret"
                    if missing
                    else "owner JWT scope differs"
                )
            hold(w, laptop, ("absent_" if missing else "replaced_") + label, message)
        w.api.objects[name] = original
