# ADR 0004 — Use standard substrates for deployment mechanisms

Proposed on 2026-12-09. Adoption makes this the review policy for new Deploy work. [Full-path audit and independent procedure verification](https://github.com/stanimirivanov/perfeng-deploy/issues/73)

## Context

The proposed writer record vector verifies two journal links while its initial predecessor and service observations sit outside the example. The laptop approval ceremony also reached a durable commit before discovering that offline isolation was unavailable. Both gaps cross boundaries that a file-format test can miss. [Writer vectors](https://github.com/stanimirivanov/perfeng-deploy/pull/26) · [Host preflight](https://github.com/stanimirivanov/perfeng-deploy/issues/69)

## Decision

Maintain one [mechanism inventory](../deployment-mechanisms.csv). A mechanism is a guarantee the operator or automation relies on, such as selecting approved bytes, authorizing a sync or resuming an interrupted write. Give the standard substrate and any Perfeng-specific policy layered over it separate rows when they have different guarantees, owners or tests. Trace both the successful path and recovery from the maintained caller to the consumer across repository boundaries.

Each row records a stable ID, stage, scope (`shipped`, `candidate`, `proposal-only` or `retired`), implementation location, guarantee, current substrate and version, class, standard alternative, accountable owner, disposition, conformance evidence and follow-up. For a standard, cite the upstream API, specification or profile version and a reproducible test of the claimed behavior. A standard envelope around a custom authorization rule classifies only the envelope. For accepted custom behavior, record why the standard cannot meet the requirement, a link to the owner's explicit acceptance and a calendar review or retirement date. The owner defines any conditions. Review earlier if the guarantee, implementation or standard changes.

Use `accept`, `replace` or `accept-with-conditions` for dispositions. During the audit, `pending` identifies historical or proposed work that still needs a decision. A replacement needs the target standard, owning issue and acceptance test. Link its PR once opened and its passing cutover evidence when landed. To authorize temporary production use, record the dated owner exception and keep the replacement tracked. A proposal or an inventory seed carries no approval.

## Qualification assertions and mechanism boundaries

A qualification test's expected result is conformance evidence for the mechanism it exercises. Repository-specific fixture identities, positive/negative controls and pass/fail assertions do not require a separate custom-mechanism exception merely because the test is written in Python. Record them in the existing substrate rows and their conformance references. For example, the tenant-isolation rehearsal pairs authorized OCI digest reads with restricted reads using GitHub-recorded workflow attempt results. Its verdict is qualification evidence; it does not itself authorize a deployment, issue credentials or replace an approval.

This boundary does not exempt operational policy: a new authorization decision, trust protocol, freshness rule, recovery journal or fencing scheme still requires its own classification, even if implemented in a test helper or carried by a standard envelope. Nor does it turn custom behavior into a standard by naming an API. Review the actual consumer and effect. Preserve an obsolete inventory row as retired and link its replacement evidence so previous declarations remain understandable.

## Offline operational proposals

Use `proposal-only` for a custom rule exercised offline while the owner's disposition is `pending`. Declare the row when it changes. Record the implementation, the proposed guarantee and the executable boundary evidence in the inventory. Leave owner acceptance and its expiration empty. A proposed review appointment belongs in the rationale.

Register each boundary check in the declaration validator. The check builds the wheel from the reviewed commit, verifies that the proposal implementation is absent, and exercises the installed entry point with the prerequisites for the protected operation or positive verdict. The case must reach the installed hold and show the protected effect or verdict was withheld. A skipped case, a missing test or an unrelated refusal fails the check. The boundary runs for every proposal-only row in the head inventory, including on PRs that leave its row untouched. Reviewers verify that the exclusion and regression cover each proposed rule's real entry point. The proof qualifies room for offline review while preserving the runtime hold.

Moving a custom proposal into `candidate` or `shipped` requires its accountable owner's current, explicit decision for the exact guarantee and implementation scope. Record the decision link, applicable conditions and review date in its row. The checker enforces classification, decision fields and date. The reviewer verifies the linked decision and covered scope. Keep independent target qualification and production approvals separate.

## Native configuration profiles

Selecting documented values of a standard mechanism is a configuration profile, not a custom substrate merely because the project chooses a stricter setting than the upstream minimum. Classify the mechanism by the API that implements the claimed behavior. Record the exact API/version, selected values, requirement source, and conformance tests. Keep a separate row when the selected profile has a distinct guarantee from the upstream baseline. Do not claim that the upstream baseline mandates the supplemental choices.

For preparation Jobs, #106 requires Linux, an explicit positive `runAsUser` with `runAsNonRoot`, `RuntimeDefault` seccomp, `readOnlyRootFilesystem: true`, and no capability additions. These are native Kubernetes v1.35 PodSpec/SecurityContext settings. Kubernetes supplies their runtime semantics; the publisher's checker validates that the rendered candidate selects them. The Restricted profile and the supplemental native configuration therefore have separate standard rows. The checker being project-written does not itself create a new runtime security mechanism. Tests must exercise both refusal of missing settings and compatibility of the selected images. This classification does not claim that an offline manifest check proves target enforcement.

This rule does not cover custom interpreters or runtime enforcement, or new authorization, identity, freshness, fencing and recovery semantics composed from API calls. Those still need their own standard or accepted-custom justification. In review, distinguish (1) the native field and documented semantics, (2) the project's selected value and approved requirement, and (3) any additional behavior implemented by the project. Classify the third separately when present. Do not retire a real mechanism or relabel it standard solely to pass the check.

## Merge review

For every PR, declare the IDs of all new or changed mechanisms and update their rows and tests in that PR. For a change with no mechanism impact, give a concrete reason. **Deployment mechanism classification** compares the committed inventory at the merge base of the target and head with the committed head inventory. Any added or modified row missing from the declaration fails, including when the declaration is `none`. Preserve row IDs and mark withdrawn mechanisms `retired` with evidence. The reviewer also checks for mechanism changes outside the inventory, verifies the guarantee at its consumer and withholds merge for omissions, unsupported classifications or expired exceptions. New and changed mechanisms must meet the standard, accepted-custom or offline proposal rule. The rest of the historical inventory can be completed in parallel.

Protected `main` requires **Deployment mechanism classification** from GitHub Actions. Editing the PR description reruns the check on the same head commit. [Audit #73](https://github.com/stanimirivanov/perfeng-deploy/issues/73) tracks the failed and corrected declarations. Human review judges completeness and the owner’s justification.

## Check the declaration before delivery

The Actions job tests the inventory rules and reads the body and immutable base/head pair from its PR event. Run the same validator on the committed local head against the fetched PR target before pushing a revision or delivering a PR. Stage the pinned local tools from the Release handoff workflow when the head contains offline proposals. The migration boundary uses kubectl v1.35.0, curl and `PERFENG_TEST_COSIGN` pointing to the pinned Cosign binary.

```sh
gh pr view 110 --json body --jq .body > /tmp/perfeng-pr-body.md
uv run --locked --extra publisher python tests/test_mechanism_review.py \
  --base origin/main --pr-body /tmp/perfeng-pr-body.md
```

Substitute the current PR number and target ref, including the prerequisite branch for a stacked PR. Before opening a PR, validate the proposed body file that will be passed to `gh pr create --body-file`. Repeat after changing the declaration or inventory. Resolve a failed preflight before delivering the change. Missing or unknown declarations, pending installable mechanisms and expired custom exceptions refuse merge with a diagnostic. Check the approved issue and recorded decisions for owner acceptance.

### Read the generated review

The same command prints changed IDs first, followed by source matches from both
revisions, pending decisions, review dates and the stage-ordered inventory.
Actions adds this view to the job summary. The CSV remains authoritative.
Use the suggested line as a minimum. Review source matches and unmapped changes
independently. A path match cannot determine acceptance or completeness.
Only a successful installed boundary test establishes the listed hold.

Add `--report /tmp/review.md` to the local declaration command to save the view.
Repeat with `--check-report /tmp/review.md` to reject stale output, including
a changed head, merge base or UTC day. Regenerate it instead of editing it.
An unrelated PR can proceed while an old exception is flagged. An exception
is current through its review date. Operations checks the applicable IDs
against the exact release checkout before relying on an exception, for example

```sh
uv run --locked --extra publisher python tests/test_mechanism_review.py --release-scope checkout-signing-authority
```

This expiry-only check rejects unknown IDs and overdue selections. It cannot
publish or establish that a selection covers the release. Under #73 an
independent reviewer still reconciles the selected IDs, owner decisions,
actual installed availability and operator evidence. Proposal exclusions
provide no positive qualification of the corresponding writers.

## Rehearsal and production

The first baseline Run uses maintained entry points and identifies the inventory rows it exercised. Its release, target, procedure revision, Run ID and opened original with registered size, digest and policy linkage bind the evidence. It can proceed before the audit closes. [Baseline rehearsal](https://github.com/stanimirivanov/perfeng-deploy/issues/71)

The audit closes when a reviewer independent of each mechanism's author reconciles the complete path, all rows have owners and dispositions, and a second operator independently completes the maintained procedure on a fresh target. Environment #443 covers the independent readiness checkpoint. The same operator continues on the same release and target through the Run and verified original. Capture one-time and recurring hands-on time, elapsed time, decisions, credential prompts, retries and requests for help. Record and repeat failed cold steps after fixes. A missing independent reviewer or installer leaves that leg open. [Independent readiness](https://github.com/stanimirivanov/perfeng-environment/issues/443) · [Run handoff](https://github.com/stanimirivanov/perfeng-environment/issues/439)

Production enablement requires the finished audit and independent rehearsal. Operations verifies each production-path replacement landed and passed or has an explicit, in-date exception from its accountable owner. Existing release verification and provider qualification still apply. Operations records the separate decision to open the existing publication gate. Private evidence and populated credentials stay in approved custody. [Registry qualification](https://github.com/stanimirivanov/k8s-infrastructure/issues/226)
