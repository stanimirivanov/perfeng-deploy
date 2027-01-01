# Evidence for offline preflight

[Perfeng #312](https://github.com/stanimirivanov/perfeng-deploy/issues/312)
ends after checking the retained release and local tool. Infrastructure
vacancy is unavailable. Keep the approved distribution in service. No part
of the replay establishes an operational session, target access or release
permission. A failure invalidates this candidate, including previous passes.

## Displaced checks and owners

| Former handoff guarantee | Go check or remaining gate |
| --- | --- |
| Quality, interfaces, locks, unit and integration tests | Installed Go preflight runs formatting, vet, locked module verification, uncached tests, race and clean archive rebuild on Linux amd64. |
| Clean installation and operator instructions | Deployment mechanism classification independently rebuilds from an explicit production list. TestCandidateBook checks the [runbook](installer-runbook.md#approved-inputs) against the Go parser, stop and recovery. No contributor commands in the installed PATH. |
| Pinned actions, declaration, inventory and proposal exclusions | Check the archived actions and workflows, base-to-head declaration and every held invocation. The seven proposals are unreachable. Require the GitHub Actions classification on every PR revision and readiness event. Push and scheduled runs repeat the offline evidence. |
| Paired progress and broken predecessors | Two isolated sessions each run preflight once and attempt vacancy once. Stop on the first refusal. Negative probes and restoration are separate controls, never extra stage retries. No stage may exceed three calls. Check actual output, owner and effect evidence per call. |
| Exact membership, statement and branch coverage | The coverage job counts production statements and decision outcomes separately, each at least 90%, across unit and installed runs. Test-only instruments are never candidates. See the decision map below. |
| Independent verification and release inputs | Verify the tested bytes and local reports in the same job. Distribution and published file membership, SOPS and additional tools remain Deploy gates under [#315](https://github.com/stanimirivanov/perfeng-deploy/issues/315). |
| Continuous [#302](https://github.com/stanimirivanov/perfeng-deploy/issues/302) journey, downstream writer, lost reply and recovery | Deploy owns [#313](https://github.com/stanimirivanov/perfeng-deploy/issues/313) predecessor and [#314](https://github.com/stanimirivanov/perfeng-deploy/issues/314) book checks, in that order. Each later operation needs its own real predecessor, refusal, bounded calls, recovery links and independent evidence before credit. Restore the complete journey before release. |
| Manual mutation, artifact retention, selection, independent Operations review and publication | Release owners must re-establish same-run tested installer, verified report and descriptor linkage, file set and transfer qualification before publishing. Release handoff stays manual and held, including during recovery. No upload or download of job artifacts here. |

## Decision map

- Parse, custody, missing input and malformed records — TestInvalidArguments,
  TestPrivateSession, TestReadRecordsRefusesIncompleteOrLinkedSession and
  TestCandidateFailsClosed. Never turn an incomplete selection into a host check.
- Membership, policy, signature, receipt, denial and freshness —
  TestRetainedMembership, TestResolveRetainedSelection and TestInstalled.
  Remove approval and receipt separately, restore identical bytes and require
  success. Recheck after changes during proof. Never restore withdrawn authority.
- Digest, OCI closure, manifest identity and archive safety —
  TestSelectedMembersAreReverified, TestPhysicalGraphRejectsMissingOrChangedMember,
  TestProofManifestBindsExactSubject, TestChildSelectionAndIndex and TestLayer.
- Inventory, Secret contents, automatic sync, duplicate resources, references,
  handoff and SBOM — TestRuntimeInputs and TestEnrolledRelease. Each validation
  site matters even where several predicates share one refusal helper.
- Independent provenance and host — TestIndependentProofClaims,
  TestHostRefusesUnapprovedTool and TestInstalled. Distinguish invalid signature
  from verifier unavailability and interruption. Never credit a failed check.
- Effects, withheld proposals, progress, evidence identity and recovery —
  TestInstalled and TestInstalledEvidence. A missing required test or observation
  blocks the claim even when the process exits zero.

## How to read the measurements

Run `go run ./tests/coverage` at the archive root after staging the
[offline tools](go-preflight-candidate.md#reproduce-the-offline-check).
The checked test list must match the declarations and both actual test
runs. Count Go statement weights once across matching unit and subprocess
profiles. Each of the 80 retained invocations and each named bootstrap case
in the coverage inventory must leave its own profile. The six additional
retained fault injections run on the unmodified installer.

The [bootstrap pair](go-bootstrap.md) adds two independent runs with
separate clean, historical, writable-root and recovery sessions. The authority
identifier in each report belongs to its recovery session. Compare the
revision, challenge, mode, book, installer, expected cases and effect counts.
Reject missing, stale or mixed evidence. The traced storage and pre-rename
injections run outside coverage. A successful fresh acquisition must lead
to fresh preflight independently of lost-output recovery.

In a separate source copy, count both outcomes of if and loop conditions,
range iteration and completion, switch arms including implicit no-match,
and each release validation call. Compound predicates evaluate once with
normal Go short circuiting. This measure does not count individual operands.
Every release validation site also needs a refusal, regardless of the total.
Review uncovered locations in the job log and update the test list with
the implementation. TestCoverageControls exercises malformed membership,
count disagreement, overlaps and rounding. TestIndexedGuards, TestReleaseGuards,
TestReferenceBoundaries, TestRuntimeGuards and TestInventoryGuards cover the
individual release checks. TestEffectObserver rejects injected effects.

Each signed session records 43 calls. Calls 39–43 capture the restored
verifier control, a full device, restored stdout, a closed pipe and restored
stdout again. Both builds must show one offline proof and one exact result
write attempt per call. Check ENOSPC and EPIPE, exit 1, exact stderr, intact
session contents, no target requests and no dispatch. Each successful capture
must match the original bytes. Only the initial preflight counts toward
journey progress. The two sets of 40 ordinary calls include these probes.
The external challenge, seal, synthetic signed inputs, times, transcript
hashes and fixture digests distinguish them. Only deterministic decisions
go into the cross-builder comparison. Keep raw traces in private temporary
storage. This checks consistency within the reviewed job. It provides no
trust in an arbitrary producer or in a self-supplied key. Require review
of changed checks. The archived action audit does not replace release
owners' distribution, dependency audit or mutation gates.

## Recovery

Require exit zero and the complete expected JSON, including the final newline.
Discard any partial capture or result from a failed command. On an output
refusal, restore writable stdout and reconfirm current authority and inputs
before explicitly repeating plain preflight with the unchanged synthetic
session. Never infer vacancy or retry automatically. Check the child's /tmp
user quota as well as free space for snapshot failures. Use private executable
storage supporting O_TMPFILE with space for concurrent proof and snapshot
copies. Changing only the parent's TMPDIR leaves the child on /tmp
([#324](https://github.com/stanimirivanov/perfeng-deploy/issues/324)).

[Deploy authorized one static installer](https://github.com/stanimirivanov/perfeng-deploy/issues/325#issuecomment-8289396913)
for the reviewed 1490946 behavior. Compare clean Linux amd64 Go 1.27.3 static
builds against the authorized SHA-256 in the workflow. Compare standard builds
within each builder. Never derive a replacement reference from a failed build.
Obtain renewed Deploy approval for a different static digest. Changes to
delivery semantics require both owners. Reassess Operations authority on
trust or policy changes and obtain separate approval for dependency changes.
Repeat affected checks after evidence, documentation or workflow changes.
Require protected delivery and merged verification before downstream use.
Correct the fault without reintroducing silent output loss.

Withdraw the candidate on mismatch. Isolate this run, retain the approved
installer and original inputs, and follow the named recovery in the book.
Rebuild from the reviewed source and repeat both sessions and the independent
check before reconsideration. Only Operations may renew policy or confirm
a different selection. [Operations #13](https://github.com/stanimirivanov/registry-operations/issues/13#issuecomment-8289397531)
covers signed v1 offline only. Require age strictly below 24 hours, valid
expiry and review by 2027-01-29 UTC. Suspend on withdrawal, lapse, uncertain
trust, material contract change or failed controls. No dispatch, transfer,
downgrade or live retry is a recovery step here.
