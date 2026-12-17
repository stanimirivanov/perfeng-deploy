"""Recognize only the operator book's closed Markdown and command grammar."""

from dataclasses import dataclass
import re

from handoff.installer import Route

INPUTS = {
    "INSTALL_ENV": "path | Operations | setup,acquisition,reader,root,sync,inputs,database,foundations,cold,preparation,ledger,access,report | venv,python,launcher",
    "INSTALLER_FILES": "path | Operations | setup | requirements,wheel",
    "CHECKOUT_SESSION": "record | Operations | acquisition,reader,root,sync,inputs,database,foundations,cold,preparation,ledger,access,report | session",
    "DESCRIPTOR_DIGEST": "digest | Operations | acquisition | digest",
    "INPUT_STAGE": "stage | Operations | inputs | --stage",
    "CHECKOUT_TARGET": "target | Infrastructure | acquisition | --fresh-target",
    "WORKLOAD_WRITER": "kubeconfig | Infrastructure | access | --live-writer",
    "KIND_REGISTRATIONS": "path | Infrastructure | acquisition | registry environment",
}
STAGES = {
    "setup": ("venv", "dependencies", "wheel"),
    "acquisition": ("acquire-approved", "vacancy"),
    "reader": ("image-reader",),
    "root": ("compare-project", "preview-root", "create-root"),
    "sync": ("preview-root-sync", "sync-root"),
    "storage": 8,
    "inputs": ("stage-inputs",),
    "database": ("deliver-postgres-tls", "deliver-postgres-password"),
    "foundations": ("deliver-seaweedfs", "sync-postgres", "sync-seaweedfs"),
    "cold": ("cold-worker",),
    "preparation": ("database-roles", "keycloak-database"),
    "ledger": ("preview-migration", "observe-migration"),
    "migration": 172,
    "runtime": 173,
    "policy": 84,
    "access": ("workload-access",),
    "workloads": 175,
    "run": 174,
    "report": ("run-status", "verify-original"),
}
# Bootstrap is fixed to the reviewed distribution. No general uv or shell route.
SETUP = dict(
    zip(
        (
            'uv venv --python 3.12 "$INSTALL_ENV"',
            'uv pip install --python "$INSTALL_ENV/bin/python" --require-hashes -r "$INSTALLER_FILES/installer-requirements.txt"',
            'uv pip install --python "$INSTALL_ENV/bin/python" --no-deps "$INSTALLER_FILES/perfeng_handoff-0.2.0-py3-none-any.whl"',
        ),
        STAGES["setup"],
        strict=True,
    )
)
BINDINGS = {
    '"$CHECKOUT_SESSION"': ("record", "/approved/session"),
    '"$DESCRIPTOR_DIGEST"': ("digest", "sha256:" + "a" * 64),
    '"$INPUT_STAGE"': ("stage", "foundations"),
    '"$CHECKOUT_TARGET"': ("target", "perfeng/sample-disposable"),
    '"$WORKLOAD_WRITER"': ("kubeconfig", "/approved/writer"),
}
FIELDS = ("Prerequisites", "Authority", "Action", "Expect", "Stop/resume")
BASE = "https://github.com/stanimirivanov/perfeng-deploy/issues/"


@dataclass(frozen=True)
class Link:
    stage: str
    issue: int
    comment: int = 0
    digest: str = ""


def require(condition, line, reason):
    if not condition:
        raise ValueError(f"line {line}: {reason}")


def example(command, line):
    if command in SETUP:
        return SETUP[command]
    launcher, _, tail = command.partition(" ")
    verb, *args = tail.split(" ")
    require(
        launcher == '"$INSTALL_ENV/bin/perfeng-install"'
        and verb
        in {
            "acquire-approved",
            "preflight",
            *STAGES["root"],
            *STAGES["sync"],
            *STAGES["database"],
            *STAGES["foundations"],
            *STAGES["preparation"],
            *STAGES["ledger"],
            *STAGES["report"],
        },
        line,
        "unsupported command",
    )
    require(
        all(
            arg in BINDINGS
            or arg
            in {
                "--anonymous",
                "--stage",
                "--fresh-target",
                "--live-writer",
                "--image-reader",
                "--cold-worker",
            }
            for arg in args
        ),
        line,
        "unsupported command operand",
    )
    bindings = [BINDINGS.get(a, (a, a)) for a in args]
    types = tuple(kind for kind, _ in bindings)
    values = [value for _, value in bindings]
    try:
        route = Route.parse([verb, *values])
    except ValueError as exc:
        raise ValueError(f"line {line}: invalid command") from exc
    require(route.arguments == types, line, "wrong argument binding")
    return route


def status(stage, action, line):
    expected = STAGES[stage]
    if isinstance(expected, int):
        require(
            action == f"Planned [#{expected}]({BASE}{expected})",
            line,
            "missing owning issue",
        )
        return Link(stage, expected)
    supported = "setup" if stage == "setup" else " ".join(expected)
    if action == "Supported " + supported:
        return None
    match = re.fullmatch(
        r"Rehearsed \[evidence\]\("
        + re.escape(BASE)
        + r"(\d+)#issuecomment-(\d+)\) (sha256:[a-f0-9]{64})",
        action,
    )
    require(match, line, "missing supported action or evidence")
    return Link(stage, int(match[1]), int(match[2]), match[3])


def check_prose(row, line):
    require(
        not row.startswith((" ", "\t", ">", "~~~", "<", "|"))
        and "```" not in row
        and "](" not in row
        and "][" not in row
        and not row.startswith("[")
        and not re.search(
            r"(?:^|\s|`)(?:uv|kubectl|perfeng-install|bash|sh) (?!v?\d)", row
        ),
        line,
        "unsupported markup or linked action",
    )


def sections(text):
    line = 1
    stage = None
    fenced = False
    for line, row in enumerate(text.splitlines(), 1):
        if row == "```sh" and not fenced:
            require(stage, line, "command outside stage")
            fenced = True
        elif row == "```" and fenced:
            fenced = False
        elif fenced:
            yield stage, "call", example(row, line), line
        elif row.startswith("## ") and row != "## Approved inputs":
            check_prose(row, line)
            stage = row[3:].partition(" — ")[0]
            require(stage in STAGES, line, "unknown stage")
            yield stage, "heading", None, line
        elif row.startswith("- "):
            name, _, value = row[2:].partition(": ")
            require(stage and name in FIELDS and value.strip(), line, "invalid field")
            if name != "Action":
                check_prose(value, line)
            yield stage, name, value, line
        elif row.startswith("|") and not stage:
            yield None, "input", row, line
        else:
            check_prose(row, line)
    require(not fenced, line, "unclosed fence")


def audit(text):
    groups = {}
    declarations = []
    for stage, key, value, line in sections(text):
        if key == "input":
            declarations.append(value)
        elif key == "heading":
            require(stage not in groups, line, "duplicate stage")
            groups[stage] = {}
        else:
            groups[stage].setdefault(key, []).append((value, line))
    expected = [
        "| Symbol | Type | Authority | Stage | Argument |",
        "| --- | --- | --- | --- | --- |",
    ]
    require(
        declarations == expected + [f"| {k} | {v} |" for k, v in INPUTS.items()],
        1,
        "invalid input declarations",
    )
    require(list(groups) == list(STAGES), 1, "missing or reordered stage")
    routes, links = [], []
    for stage, group in groups.items():
        calls = group.pop("call", [])
        require(
            len(calls) <= 3, calls[-1][1] if calls else 1, "stage call budget exceeded"
        )
        require(
            all(len(group.get(k, [])) == 1 for k in FIELDS),
            1,
            f"{stage} needs five fields",
        )
        action, line = group["Action"][0]
        if link := status(stage, action, line):
            links.append(link)
        expected = STAGES[stage]
        ids = tuple(v if isinstance(v, str) else v.operation for v, _ in calls)
        require(
            ids == (() if isinstance(expected, int) else expected),
            line,
            "calls differ from supported action",
        )
        routes.extend(v for v, _ in calls if isinstance(v, Route))
    return routes, links
