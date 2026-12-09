# ADR 0004 — Use standard substrates for deployment mechanisms

Proposed on 2026-12-09. Adoption makes this the review policy for new Deploy work. [Full-path audit and independent procedure verification](https://github.com/stanimirivanov/perfeng-deploy/issues/73)

## Context

The proposed writer record vector verifies two journal links while its initial predecessor and service observations sit outside the example. The laptop approval ceremony also reached a durable commit before discovering that offline isolation was unavailable. Both gaps cross boundaries that a file-format test can miss. [Writer vectors](https://github.com/stanimirivanov/perfeng-deploy/pull/26) · [Host preflight](https://github.com/stanimirivanov/perfeng-deploy/issues/69)

## Decision

Maintain one [mechanism inventory](../deployment-mechanisms.csv). A mechanism is a guarantee the operator or automation relies on, such as selecting approved bytes, authorizing a sync or resuming an interrupted write. Give the standard substrate and any Perfeng-specific policy layered over it separate rows when they have different guarantees, owners or tests. Trace both the successful path and recovery from the maintained caller to the consumer across repository boundaries.

Each row records a stable ID, stage, scope (shipped, candidate or retired), implementation location, guarantee, current substrate and version, class, standard alternative, accountable owner, disposition, conformance evidence and follow-up. For a standard, cite the upstream API, specification or profile version and a reproducible test of the claimed behavior. A standard envelope around a custom authorization rule classifies only the envelope. For accepted custom behavior, record why the standard cannot meet the requirement, a link to the owner's explicit acceptance and a calendar review or retirement date. The owner defines any conditions. Review earlier if the guarantee, implementation or standard changes.

Use `accept`, `replace` or `accept-with-conditions` for dispositions. During the audit, `pending` identifies historical or proposed work that still needs a decision. A replacement needs the target standard, owning issue and acceptance test. Link its PR once opened and its passing cutover evidence when landed. To authorize temporary production use, record the dated owner exception and keep the replacement tracked. A proposal or an inventory seed carries no approval.

## Merge review

For every PR into main, declare the IDs of all new or changed mechanisms and update their rows and tests in that PR. For a change with no mechanism impact, give a concrete reason. The check **Deployment mechanism classification** validates the table and the declaration. The reviewer compares the diff with the declared scope, checks the named guarantee at its consumer and withholds merge for an omission, unsupported classification or expired exception. New and changed mechanisms must meet the standard or accepted-custom rule now. The rest of the historical inventory can be completed in parallel. There is no new installer command.

After this PR has passed and its workflow is on main, require the named GitHub Actions check on protected main, preserving existing protection. Verify an undeclared PR is refused and a corrected declaration passes. Human review judges completeness and the owner’s justification. GitHub cannot infer those from a file path or a PR description.

## Rehearsal and production

The first baseline Run uses maintained entry points and identifies the inventory rows it exercised. Its release, target, procedure revision, Run ID and opened original with registered size, digest and policy linkage bind the evidence. It can proceed before the audit closes. [Baseline rehearsal](https://github.com/stanimirivanov/perfeng-deploy/issues/71)

The audit closes when a reviewer independent of each mechanism's author reconciles the complete path, all rows have owners and dispositions, and a second operator independently completes the maintained procedure on a fresh target. Environment #443 covers the independent readiness checkpoint. The same operator continues on the same release and target through the Run and verified original. Capture one-time and recurring hands-on time, elapsed time, decisions, credential prompts, retries and requests for help. Record and repeat failed cold steps after fixes. A missing independent reviewer or installer leaves that leg open. [Independent readiness](https://github.com/stanimirivanov/perfeng-environment/issues/443) · [Run handoff](https://github.com/stanimirivanov/perfeng-environment/issues/439)

Production enablement requires the finished audit and independent rehearsal. Operations verifies each production-path replacement landed and passed or has an explicit, in-date exception from its accountable owner. Existing release verification and provider qualification still apply. Operations records the separate decision to open the existing publication gate. Private evidence and populated credentials stay in approved custody. [Registry qualification](https://github.com/stanimirivanov/k8s-infrastructure/issues/226)
