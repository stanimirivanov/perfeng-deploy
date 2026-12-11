# ADR 0004 — Use standard substrates for deployment mechanisms

Proposed on 2026-12-09. Adoption makes this the review policy for new Deploy work. [Full-path audit and independent procedure verification](https://github.com/stanimirivanov/perfeng-deploy/issues/73)

## Context

The proposed writer record vector verifies two journal links while its initial predecessor and service observations sit outside the example. The laptop approval ceremony also reached a durable commit before discovering that offline isolation was unavailable. Both gaps cross boundaries that a file-format test can miss. [Writer vectors](https://github.com/stanimirivanov/perfeng-deploy/pull/26) · [Host preflight](https://github.com/stanimirivanov/perfeng-deploy/issues/69)

## Decision

Maintain one [mechanism inventory](../deployment-mechanisms.csv). A mechanism is a guarantee the operator or automation relies on, such as selecting approved bytes, authorizing a sync or resuming an interrupted write. Give the standard substrate and any Perfeng-specific policy layered over it separate rows when they have different guarantees, owners or tests. Trace both the successful path and recovery from the maintained caller to the consumer across repository boundaries.

Each row records a stable ID, stage, scope (shipped, candidate or retired), implementation location, guarantee, current substrate and version, class, standard alternative, accountable owner, disposition, conformance evidence and follow-up. For a standard, cite the upstream API, specification or profile version and a reproducible test of the claimed behavior. A standard envelope around a custom authorization rule classifies only the envelope. For accepted custom behavior, record why the standard cannot meet the requirement, a link to the owner's explicit acceptance and a calendar review or retirement date. The owner defines any conditions. Review earlier if the guarantee, implementation or standard changes.

Use `accept`, `replace` or `accept-with-conditions` for dispositions. During the audit, `pending` identifies historical or proposed work that still needs a decision. A replacement needs the target standard, owning issue and acceptance test. Link its PR once opened and its passing cutover evidence when landed. To authorize temporary production use, record the dated owner exception and keep the replacement tracked. A proposal or an inventory seed carries no approval.

## Qualification assertions and mechanism boundaries

A qualification test's expected result is conformance evidence for the mechanism it exercises. Repository-specific fixture identities, positive/negative controls and pass/fail assertions do not require a separate custom-mechanism exception merely because the test is written in Python. Record them in the existing substrate rows and their conformance references. For example, the tenant-isolation rehearsal pairs authorized OCI digest reads with restricted reads using GitHub-recorded workflow attempt results. Its verdict is qualification evidence; it does not itself authorize a deployment, issue credentials or replace an approval.

This boundary does not exempt operational policy: a new authorization decision, trust protocol, freshness rule, recovery journal or fencing scheme still requires its own classification, even if implemented in a test helper or carried by a standard envelope. Nor does it turn custom behavior into a standard by naming an API. Review the actual consumer and effect. Preserve an obsolete inventory row as retired and link its replacement evidence so previous declarations remain understandable.

## Native configuration profiles

Selecting documented values of a standard mechanism is a configuration profile, not a custom substrate merely because the project chooses a stricter setting than the upstream minimum. Classify the mechanism by the API that implements the claimed behavior. Record the exact API/version, selected values, requirement source, and conformance tests. Keep a separate row when the selected profile has a distinct guarantee from the upstream baseline. Do not claim that the upstream baseline mandates the supplemental choices.

For preparation Jobs, #106 requires Linux, an explicit positive `runAsUser` with `runAsNonRoot`, `RuntimeDefault` seccomp, `readOnlyRootFilesystem: true`, and no capability additions. These are native Kubernetes v1.35 PodSpec/SecurityContext settings. Kubernetes supplies their runtime semantics; the publisher's checker validates that the rendered candidate selects them. The Restricted profile and the supplemental native configuration therefore have separate standard rows. The checker being project-written does not itself create a new runtime security mechanism. Tests must exercise both refusal of missing settings and compatibility of the selected images. This classification does not claim that an offline manifest check proves target enforcement.

This rule does not cover custom interpreters or runtime enforcement, or new authorization, identity, freshness, fencing and recovery semantics composed from API calls. Those still need their own standard or accepted-custom justification. In review, distinguish (1) the native field and documented semantics, (2) the project's selected value and approved requirement, and (3) any additional behavior implemented by the project. Classify the third separately when present. Do not retire a real mechanism or relabel it standard solely to pass the check.

## Merge review

For every PR into main, declare the IDs of all new or changed mechanisms and update their rows and tests in that PR. For a change with no mechanism impact, give a concrete reason. The check **Deployment mechanism classification** validates the table and the declaration. The reviewer compares the diff with the declared scope, checks the named guarantee at its consumer and withholds merge for an omission, unsupported classification or expired exception. New and changed mechanisms must meet the standard or accepted-custom rule now. The rest of the historical inventory can be completed in parallel. There is no new installer command.

Protected `main` requires **Deployment mechanism classification** from GitHub Actions. Editing the PR description reruns the check on the same head commit. [Audit #73](https://github.com/stanimirivanov/perfeng-deploy/issues/73) tracks the failed and corrected declarations. Human review judges completeness and the owner’s justification.

## Check the declaration before delivery

The inventory unit tests are deterministic and do not read a PR body from an ambient environment variable. The required Actions job tests those rules and then explicitly validates its PR event. Use that same validator before pushing a revision or delivering a PR:

```sh
gh pr view 110 --json body --jq .body > /tmp/perfeng-pr-body.md
python3 tests/test_mechanism_review.py --pr-body /tmp/perfeng-pr-body.md
```

Substitute the current PR number. Before opening a PR, validate the proposed body file that will be passed to `gh pr create --body-file`. Repeat after changing the declaration or inventory. A known failing preflight is an unresolved implementation or classification task: resolve it before delivering the PR as completed. Report a genuinely missing owner decision only after checking the approved issue and recorded decisions; routine profile choices do not create a new owner-exception ceremony. A successful inventory-only test is not a successful declaration check. Missing/unknown declarations, pending mechanisms and expired custom exceptions still refuse merge, with a specific diagnostic. Correct the actual classification or use an already recorded owner decision; do not generate approval links or dates to satisfy CI.

## Rehearsal and production

The first baseline Run uses maintained entry points and identifies the inventory rows it exercised. Its release, target, procedure revision, Run ID and opened original with registered size, digest and policy linkage bind the evidence. It can proceed before the audit closes. [Baseline rehearsal](https://github.com/stanimirivanov/perfeng-deploy/issues/71)

The audit closes when a reviewer independent of each mechanism's author reconciles the complete path, all rows have owners and dispositions, and a second operator independently completes the maintained procedure on a fresh target. Environment #443 covers the independent readiness checkpoint. The same operator continues on the same release and target through the Run and verified original. Capture one-time and recurring hands-on time, elapsed time, decisions, credential prompts, retries and requests for help. Record and repeat failed cold steps after fixes. A missing independent reviewer or installer leaves that leg open. [Independent readiness](https://github.com/stanimirivanov/perfeng-environment/issues/443) · [Run handoff](https://github.com/stanimirivanov/perfeng-environment/issues/439)

Production enablement requires the finished audit and independent rehearsal. Operations verifies each production-path replacement landed and passed or has an explicit, in-date exception from its accountable owner. Existing release verification and provider qualification still apply. Operations records the separate decision to open the existing publication gate. Private evidence and populated credentials stay in approved custody. [Registry qualification](https://github.com/stanimirivanov/k8s-infrastructure/issues/226)
