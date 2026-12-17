"""Exercise the shipped book and reject inert historical recipes without execution."""

from pathlib import Path
import hashlib
import re
import pytest
from installer.book import audit, example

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
