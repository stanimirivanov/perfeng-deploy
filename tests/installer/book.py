"""Recognize only the operator book's closed Markdown and command grammar."""

from dataclasses import dataclass
import re

from handoff.installer import Route

DISTRIBUTION = '"$OPERATIONS_ENV/bin/python" -I -m handoff.distribution "$CHECKOUT_SESSION" "$DESCRIPTOR_DIGEST" "$INSTALLER_ARCHIVE" "$INSTALLER_FILES"'
INPUTS = {
    "OPERATIONS_ENV": "path | Operations | distribution | verifier",
    "INSTALLER_ARCHIVE": "path | Deploy | distribution | source",
    "INSTALL_ENV": "path | Operations | setup,acquisition,reader,root,sync,inputs,database,foundations,cold,preparation,ledger,access,report | venv,python,launcher",
    "INSTALLER_FILES": "path | Operations | distribution,setup | requirements,wheel",
    "CHECKOUT_SESSION": "record | Operations | distribution,acquisition,reader,root,sync,inputs,database,foundations,cold,preparation,ledger,access,report | session",
    "DESCRIPTOR_DIGEST": "digest | Operations | distribution,acquisition | digest",
    "INPUT_STAGE": "stage | Operations | inputs | --stage",
    "CHECKOUT_TARGET": "target | Infrastructure | acquisition | --fresh-target",
    "WORKLOAD_WRITER": "kubeconfig | Infrastructure | access | --live-writer",
    "PERFENG_SOPS": "path | Infrastructure | acquisition,foundations | SOPS environment",
    "KIND_REGISTRATIONS": "path | Infrastructure | acquisition | registry environment",
}
STAGES = {
    "distribution": ("verify-installer",),
    "setup": ("venv", "dependencies", "wheel"),
    "acquisition": ("acquire-approved", "vacancy"),
    "reader": ("image-reader",),
    "root": ("compare-project", "preview-root", "create-root"),
    "sync": ("preview-root-sync", "sync-root"),
    "inputs": ("stage-inputs",),
    "storage": 8,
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


# The shipped book and the verified routine report must agree on one stop.
# Only update this disposition with new continuous evidence.
OFFLINE_STOP = {
    "last_success": "database-roles",
    "last_durable_result": "original roles Job UID, sealed claim and audit witness",
    "first_gap": {
        "operation": "keycloak-database",
        "kind": "separate approval",
        "reason": "this session has no Keycloak approval, claim, writer or guards",
        "owner": "Database and Infrastructure",
        "next_action": "Obtain separate approval and enroll the Keycloak claim, writer and guards before continuing",
    },
}


# Narrative claims about the recorded journey belong in this closed section.
# Operational instructions can evolve independently of the reviewed evidence.
CONTINUOUS_EVIDENCE = (
    "Continuous evidence. Both clean recorded sessions compare the foundation and "
    "preparation worklists with the independently built release, including the whole "
    "PostgreSQL password Secret and CA and migration password bindings for runtime "
    "grants and schema qualification. They observe five preparation owner creates "
    "and readbacks including the bucket credential, and an uncached pull against a "
    "loopback registry. They check the original readiness file and returned digest "
    "after the final sync and again around roles, which consumes that checkpoint. "
    "The recorder counts conditional claim PATCH attempts separately from seals and "
    "Storage POSTs, denials and creates separately from registry and Job requests. "
    "It checks the authenticated Storage and roles POST against the enrolled writer, "
    "exact API destination and namespace, approved request and original spent claim "
    "before persisting the Secret or issuing a Job audit witness. It verifies the "
    "original Job UID and witness, the administrator's PGPASSWORD and the distinct "
    "MIGRATION_PASSWORD and RUNTIME_PASSWORD Secret bindings and simulated logins."
)
ISOLATED_EVIDENCE = (
    "Isolated controls. A worklist mismatch stops evidence at the preceding handoff. "
    "Deploy must reconcile the fixture with the release before repeating the check. "
    "Empty claim patches stop before dispatch. A missing Storage authorization header "
    "spends one seal and denies one POST with no Secret, sync or retry. Separate roles writer "
    "denials spend one seal each without creating a Job or witness. Swapped or repeated "
    "logins block roles verification and Keycloak. Missing or altered original readiness "
    "stops at the foundation worklist before any preparation or roles claim or POST. "
    "An actual early snapshot recovery invalidates this broken-predecessor control. "
    "The installed process starts are measured independently of the routine trace. "
    "After verified roles, two fresh processes recover the original effects on a "
    "separate foundation snapshot without replay. Calls, reads and SQL probes for "
    "recovery and controls are counted separately. The bucket, runtime grants and "
    "schema qualification Jobs are unreached. These checks add no operator commands "
    "and confer no live execution authority."
)


def audit_stopping_point(text):
    stop = OFFLINE_STOP
    gap = stop["first_gap"]
    declaration = (
        "Offline journey stopping point. "
        f"The last continuous success is {stop['last_success']}. "
        f"The durable result is the {stop['last_durable_result']}. "
        f"The first gap is {gap['operation']}. "
        f"{gap['owner']} own the missing handoff. {gap['next_action']}."
    )
    paragraphs = [" ".join(p.split()) for p in text.split("\n\n")]
    start, end = "### Offline journey evidence", "### Preparation enrollment"
    require(
        paragraphs.count(start) == paragraphs.count(end) == 1,
        1,
        "missing or repeated offline journey stopping point section",
    )
    begin, finish = paragraphs.index(start), paragraphs.index(end)
    require(
        paragraphs[begin + 1 : finish]
        == [declaration, CONTINUOUS_EVIDENCE, ISOLATED_EVIDENCE],
        1,
        "inconsistent offline journey stopping point or evidence",
    )
    # Outside the reviewed section, recognize evidence labels even when Markdown
    # emphasis or code spans divide a phrase. Operator prose may refer to a
    # continuous guard or offline replay, which are distinct from journey claims.
    other = re.sub(
        r"[*_`~]", "", " ".join(paragraphs[:begin] + paragraphs[finish + 1 :])
    )
    require(
        not re.search(
            r"\b(?:journey|recording|recorder|(?:clean|recorded|offline) sessions?|last (?:continuous|verified (?:stage|result|handoff))|first (?:gap|unproven transition)|durable result|continuous evidence|isolated controls|stopping point|reached|unreached)\b",
            other,
            re.I,
        ),
        1,
        "additional offline journey stopping point or evidence",
    )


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
    if command == DISTRIBUTION:
        return "verify-installer"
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


# Reviewed cues must appear in order in the paragraph immediately before the
# action. Allow line wrapping and surrounding explanation to change.
DECISIONS = {
    "preview-root": ("`matches` is true", "`phase` is `root`"),
    "create-root": (
        "Operations approve this exact preview",
        "Infrastructure",
        "scoped creator grant",
        "activation/create.json",
    ),
    "sync-root": (
        "original root UID",
        "Operations approves this sync",
        "Infrastructure",
        "activation/sync.json",
    ),
    "deliver-postgres-tls": (
        "Skip a verified TLS row",
        "row is absent",
        "Database authorizes",
    ),
    "deliver-postgres-password": (
        "TLS UID and version",
        "Stop unless TLS is verified.",
        "Skip a verified password row",
        "row is absent",
        "Database separately authorizes",
    ),
    "sync-postgres": (
        "independent owner",
        "owner assertion",
        "fresh evidence",
        "foundations AppProject",
        "Operations approves the PostgreSQL diff",
    ),
    "sync-seaweedfs": (
        "original PostgreSQL operation",
        "Refresh the input evidence",
        "Operations approves the SeaweedFS diff",
    ),
    "database-roles": ("cold worker evidence", "roles claim", "Database approval"),
    "keycloak-database": (
        "evidence/database-roles.audit.jwt",
        "Require `verified`",
        "Database separately approves the Keycloak attempt",
    ),
    "preview-migration": (
        "verified preparation Jobs",
        "Database-signed expected ledger",
        "Never submit",
    ),
    "observe-migration": (
        "Submission remains held",
        "#120",
        "#121",
        "Observe only the existing Job",
        "enrollment/migration-authorization.json",
        "independently signed",
        "evidence/migration-observation.json",
    ),
    "verify-original": (
        "COMPLETED",
        "Download original report",
        "ci-run/original.json",
        "Control Plane",
        "GET /v1/runs/{runId}/artifacts",
        "ci-run/artifacts.json",
    ),
}


def preceding_paragraph(lines, fence):
    """Stop at a paragraph break or the previous example, even without blank lines."""
    index = fence - 1
    while index >= 0 and not lines[index].strip():
        index -= 1
    end = index + 1
    while index >= 0 and lines[index].strip() and lines[index] != "```":
        index -= 1
    return " ".join(lines[index + 1 : end])


def check_boundaries(lines, calls):
    for route, line in calls:
        if isinstance(route, str):  # Unconditional setup may share a fence.
            continue
        fence = line - 2  # One-based command line to zero-based preceding line.
        require(lines[fence] == "```sh", line, "use a separate command block")
        paragraph = preceding_paragraph(lines, fence)
        for cue in DECISIONS.get(route.operation, ()):
            _, found, paragraph = paragraph.partition(cue)
            require(found, line, f"missing decision before {route.operation}: {cue}")


def sections(lines):
    line = 1
    stage = None
    fenced = None
    for line, row in enumerate(lines, 1):
        if row == "```sh" and not fenced:
            require(stage, line, "command outside stage")
            fenced = line
        elif row == "```" and fenced:
            require(line > fenced + 1, line, "empty command block")
            fenced = None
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


def check_trace(stage, calls):
    if len(calls) > 3:
        raise ValueError(f"{stage} operator call budget exceeded: {calls}")
    if calls != ["stage-inputs", *STAGES[stage]]:
        raise ValueError(f"incomplete {stage} trace: {calls}")


def check_routine(lines, routes):
    # Both owners consume the shared worklist. Count by operation across headings.
    for stage in ("database", "preparation"):
        operations = {"stage-inputs", *STAGES[stage]}
        check_trace(stage, [r.operation for r in routes if r.operation in operations])
    # A required prose follow-up is still an invocation. Keep retries in recovery
    # instructions and use only fenced examples for routine commands.
    prose = " ".join(line for line in lines if not line.startswith('"$'))
    require(
        "The standalone check below is a diagnostic for troubleshooting only." in prose,
        1,
        "cold-worker must remain outside the routine preparation budget",
    )
    target = r"(?:inputs stage|inputs check|(?:preparation |foundations )?worklist|stage-inputs|database-roles|keycloak-database|deliver-postgres-(?:tls|password)|cold-worker)"
    if re.search(
        r"\b(?:repeat|rerun|run|invoke|use|execute|reissue)\s+(?:(?:only|the|shared|same)\s+)*`?"
        + target
        + r"\b",
        prose,
        re.I,
    ):
        raise ValueError("undeclared follow-up exceeds operator call budget")


def audit(text):
    groups = {}
    declarations = []
    lines = text.splitlines()
    for stage, key, value, line in sections(lines):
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
        check_boundaries(lines, calls)
        routes.extend(v for v, _ in calls if isinstance(v, Route))
    check_routine(lines, routes)
    audit_stopping_point(text)
    return routes, links
