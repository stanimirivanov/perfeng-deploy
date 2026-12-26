"""Exercise the shipped book and reject inert historical recipes without execution."""

from pathlib import Path
import hashlib
import re
import pytest
from installer.book import audit, example
from installer.paste import BOUNDARIES, command, rejoin

BOOK = Path("docs/installer-runbook.md").read_text()
LIVE = '"$INSTALL_ENV/bin/perfeng-install" preflight "$CHECKOUT_SESSION" --live-writer "$WORKLOAD_WRITER"'
OLD = Path(__file__).with_name("t2-draft.txt").read_text()
BLOCKS = list(re.finditer(r"```bash\n(.*?)\n```", OLD, re.S))


def test_real_book():
    routes, links = audit(BOOK)
    assert [r.operation for r in routes] == [
        "acquire-approved",
        "vacancy",
        "image-reader",
        "compare-project",
        "preview-root",
        "create-root",
        "preview-root-sync",
        "sync-root",
        "stage-inputs",
        "deliver-postgres-tls",
        "deliver-postgres-password",
        "deliver-seaweedfs",
        "sync-postgres",
        "sync-seaweedfs",
        "cold-worker",
        "database-roles",
        "keycloak-database",
        "preview-migration",
        "observe-migration",
        "workload-access",
        "run-status",
        "verify-original",
    ] and links
    assert len(BLOCKS) == 12
    assert (
        hashlib.sha256(
            Path(__file__).with_name("t2-draft.txt").read_bytes()
        ).hexdigest()
        == "99893533be115f8d8c92bb1f8e924b99548169300450e50aad0b088c6e7dd3d9"
    )


@pytest.mark.parametrize(
    "old,new",
    [
        (
            "last continuous success is database-roles",
            "last continuous success is preparation worklist",
        ),
        (
            "original roles Job UID, sealed claim and audit witness",
            "preparation worklist",
        ),
        ("first gap is keycloak-database", "first gap is migration"),
        ("Database and Infrastructure own", "Deploy owns"),
        (
            "Obtain separate approval and enroll the Keycloak claim, writer and guards before continuing",
            "Enroll the migration writer",
        ),
    ],
)
def test_offline_stopping_point(old, new):
    altered = re.sub(re.escape(old).replace(r"\ ", r"\s+"), new, BOOK)
    assert altered != BOOK
    with pytest.raises(ValueError, match="stopping point"):
        audit(altered)


@pytest.mark.parametrize("copies", [0, 2])
def test_exactly_one_offline_stopping_point(copies):
    declaration = next(
        p for p in BOOK.split("\n\n") if p.startswith("Offline journey stopping point.")
    )
    altered = BOOK.replace(declaration, "\n\n".join([declaration] * copies))
    with pytest.raises(ValueError, match="stopping point"):
        audit(altered)


@pytest.mark.parametrize(
    "claim",
    [
        "The last continuous result is the preparation worklist.",
        "The offline journey stops at the preparation worklist, before the roles command.",
        "The last **continuous** success is the preparation worklist.",
        "The continuous recording stops at the preparation worklist.",
    ],
)
@pytest.mark.parametrize(
    "location",
    ["Offline journey stopping point.", "Operations binds enrollment/preparation.json"],
)
def test_contradictory_offline_stop(claim, location):
    altered = BOOK.replace(location, claim + "\n\n" + location, 1)
    assert altered != BOOK
    with pytest.raises(ValueError, match="stopping point"):
        audit(altered)


@pytest.mark.parametrize(
    "location", ["Isolated controls.", "Operations binds enrollment/preparation.json"]
)
def test_extra_claim_in_or_outside_reviewed_evidence(location):
    altered = BOOK.replace(
        location,
        "The roles command was never reached.\n\n" + location,
        1,
    )
    with pytest.raises(ValueError, match="stopping point"):
        audit(altered)


@pytest.mark.parametrize("block", BLOCKS)
def test_retired_commands_are_inert(block):
    line = OLD.count("\n", 0, block.start(1)) + 1
    with pytest.raises(ValueError, match=f"line {line}: unsupported command"):
        example(block[1], line)


@pytest.mark.parametrize(
    "bad",
    [
        "X=value",
        "export X=foo",
        "(true)",
        "; true",
        "&& true",
        "|| true",
        "| cat",
        ">file",
        "2>&1",
        "<<EOF",
        "<<<x",
        "$(id)",
        "`id`",
        "$((1))",
        "*",
        "if true",
        "f() { :; }",
        "eval x",
        "trap x EXIT",
        "set -e",
        "jq .",
        "--template=x",
        "--unknown",
        "--live-writ",
        "kubectl create",
        "kubectl delete",
        "kubectl scale",
        "bash -c true",
        "alias x=y",
        "perfeng-s3-auth",
        "foreign-namespace",
        "sha256:" + "a" * 64,
        "$UNBOUND",
        "$@",
        "--help",
    ],
)
def test_closed_grammar(bad):
    with pytest.raises(ValueError, match="line 7"):
        example(LIVE.replace('"$WORKLOAD_WRITER"', bad), 7)


def test_fourth_call_across_fences():
    command = 'uv venv --python 3.12 "$INSTALL_ENV"'
    with pytest.raises(ValueError, match="budget"):
        audit(
            BOOK.replace(
                command, command + "\n```\n\n### Read again\n\n```sh\n" + command
            )
        )


@pytest.mark.parametrize(
    "old,new",
    [
        ("- Expect: One isolated environment with the reviewed wheel.", "- Expect: "),
        ("- Authority: Operations approves the build and paths.", ""),
        ("Planned [#8]", "Planned"),
        ("Supported workload-access", "Rehearsed"),
        ("| CHECKOUT_SESSION | record", "| CHECKOUT_SESSION | digest"),
        ("## root —", "## alternate —"),
        ("Start the #443", "[Required action](elsewhere.md) before the #443"),
        ("--fresh-target", "--unknown"),
        ('--live-writer "$WORKLOAD_WRITER"', "--live-writer"),
        ('--live-writer "$WORKLOAD_WRITER"', '--live-writer "$CHECKOUT_SESSION"'),
        ("--anonymous", "--anonymous --anonymous"),
        ("uv venv", "env uv venv"),
        ("\n```sh", "\n~~~sh"),
        ("\n```sh", "\n    hidden\n```sh"),
    ],
)
def test_malformed_book(old, new):
    altered = BOOK.replace(old, new)
    assert altered != BOOK
    with pytest.raises(ValueError):
        audit(altered)


@pytest.mark.parametrize(
    "value",
    [
        "relative",
        "/approved/../other",
        "/a b",
        "/x;id",
        "/a|b",
        "/x$(id)",
        "/x\ny",
        "/x *",
    ],
)
def test_one_operand_at_the_entry_point(value):
    from handoff.installer import Route

    with pytest.raises(ValueError):
        Route.parse(["preflight", value])


@pytest.mark.parametrize(
    "argv",
    [
        ["acquire-approved", "/session", "private", "--anonymous"],
        ["preflight", "/session", "--fresh-target", "perfeng/live"],
    ],
)
def test_wrong_release_or_target_shape(argv):
    from handoff.installer import Route

    with pytest.raises(ValueError):
        Route.parse(argv)


@pytest.mark.parametrize("before,after", BOUNDARIES)
def test_paste_boundary(before, after):
    """Keep the original commands, order and call counts. Remove just one stop."""
    with pytest.raises(ValueError, match="separate command block"):
        audit(rejoin(BOOK, before, after))


def test_grouped_setup():
    verification, setup, *rest = re.findall(r"```sh\n(.*?)\n```", BOOK, re.S)
    assert " -I -m handoff.distribution " in verification
    assert len(setup.splitlines()) == 3 and setup.startswith("uv venv ")
    assert len(rest) == 22 and all("\n" not in block for block in rest)
    audit(BOOK)


@pytest.mark.parametrize(
    "operation",
    [
        "preview-root",
        "create-root",
        "sync-root",
        "deliver-postgres-tls",
        "deliver-postgres-password",
        "sync-postgres",
        "sync-seaweedfs",
        "database-roles",
        "keycloak-database",
        "preview-migration",
        "observe-migration",
        "verify-original",
    ],
)
def test_missing_decision(operation):
    """Separate fences without the immediate operator decision are insufficient."""
    fence = "```sh\n" + command(operation)
    displaced = BOOK.replace(fence, "Continue now.\n\n" + fence)
    assert displaced != BOOK
    with pytest.raises(ValueError, match=rf"decision before {operation}"):
        audit(displaced)


@pytest.mark.parametrize(
    "operation,missing",
    [
        ("create-root", "scoped creator grant"),
        ("deliver-postgres-password", "Stop unless TLS is verified."),
        ("sync-postgres", "independent owner"),
        ("keycloak-database", "evidence/database-roles.audit.jwt"),
        ("observe-migration", "Submission remains held"),
        ("observe-migration", "existing Job"),
        ("observe-migration", "evidence/migration-observation.json"),
        ("verify-original", "Download original report"),
        ("verify-original", "GET /v1/runs/{runId}/artifacts"),
        ("verify-original", "ci-run/artifacts.json"),
    ],
)
def test_missing_evidence(operation, missing):
    with pytest.raises(ValueError, match=rf"decision before {operation}"):
        audit(BOOK.replace(missing, "unavailable"))


def test_empty_fence_is_not_a_decision():
    action = "```sh\n" + command("create-root")
    with pytest.raises(ValueError, match="empty command block"):
        audit(BOOK.replace(action, "```sh\n```\n\n" + action))


def test_reordered_actions():
    first = command("database-roles")
    second = command("keycloak-database")
    swapped = BOOK.replace(first, "SWAP").replace(second, first).replace("SWAP", second)
    with pytest.raises(ValueError, match="calls differ"):
        audit(swapped)


@pytest.mark.parametrize(
    "followup",
    [
        "Repeat the inputs stage after password delivery.",
        "Run the preparation worklist again.",
        "Repeat only `database-roles` for readback.",
        "Repeat `keycloak-database` before migration.",
    ],
)
def test_extra_routine_call_under_later_heading(followup):
    with pytest.raises(ValueError, match="budget"):
        audit(BOOK + "\n" + followup + "\n")


@pytest.mark.parametrize("stage", ["database", "preparation"])
def test_repeated_installed_action(stage):
    from installer.book import STAGES, check_trace

    calls = ["stage-inputs", *STAGES[stage]]
    for extra in calls:
        with pytest.raises(ValueError, match="budget"):
            check_trace(stage, [*calls, extra])
