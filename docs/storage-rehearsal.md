# T2 transfer review and qualification protocol

**Hold.** Review this mapping under #8 before authorizing any effect. The
[shipped book](installer-runbook.md) owns the normal path. The
[earlier procedure](installer-procedure.md#storage-credential-delivery)
remains a reference through #176. The [inert draft](../tests/installer/t2-draft.txt)
is Git blob `e921daf7113391b709a27c9114f9f25278be4d95`. Never execute it.
The approved writer must enforce each effect. Removing shell commands does
not authorize a replacement.

## Contributor disposition

#16 requested the book and its same-PR rule. GitHub shows PR #17 open.
The current book and AGENTS.md replace that draft. Keep #16 for maintainer
disposition and do not restore the superseded procedure. Keep the prior
procedure and tests until #176 proves cutover. No evidence is promoted by
this change.

For a supported stage, replace its Action with `Rehearsed [evidence](URL) sha256:…`
only after a project owner or collaborator posts a sanitized issue comment.
Use the full descriptor and the permalink to the exact comment. Its four lines
are `Sanitized rehearsal`, `Stage: <stage ID>`, `Descriptor: sha256:<64 lowercase hex>`
and `Result: passed`. Keep detailed evidence in the approved record. The link
check establishes identity and availability, not independent acceptance.

## Transfer matrix

Ranges refer to the unchanged draft, including every fenced block. The
destinations below retain the obligations. Storage and Operations must
record acceptance of any replacement mechanism before use.

| Draft lines | Obligation | Destination and disposition |
| --- | --- | --- |
| 1–19 | Independent digest, verified handoff, target ownership, distinct create and sync approvals | Book setup, acquisition and root. Replace the checkout verifier example with installed acquisition and preflight. |
| 21–30, 57–65 | Operator delegation, endpoint, maintenance scope, approvers, independent offline path | Book storage and approval record below. Historical delegation grants no new authority. |
| 31–36 | Four installation checkpoints and refusal handling | Book inputs, foundations, preparation, runtime and policy. First delivery and access below. Keep retained manifests and release-selected policy authoritative. |
| 38–46 | Fixed descriptor, identity checks, first overlap, interrupted client migration, retirement | Routine interruption protocol below. Both interruptions remain required. |
| 47–55 | Revocation start and deadline, controls, containment, retention and help | Emergency test and closeout below. No waiver for outage. |
| 67–88 | Guard, operator session, trust, target checks and Argo exclusion | Approval record and first delivery. Replace shell functions with qualified enrollment and writer checks. |
| 90–118 | Normal transfer, emergency copy, authenticity, private material and version match | Custody below. Original SFTP and GnuPG proposal held. ADR 0005 proposes testing SOPS/age, with no transfer of trust implied. |
| 120–151 | Server and client key sets, scoped single create and ambiguous results | First delivery. #19 and #20 replace local request construction and direct create. |
| 153–178 | Preparation input, retained Job submission, completion and recovery | First delivery. #21 must accept the exact retained bytes. No local reconstruction. |
| 180–224 | Conditional publication, observer and same-scope negative probes | Access controls below and #84. No general AWS CLI route. |
| 226–263 | Guarded shutdown, preconditions, volume preservation, client restart and second retirement | Routine interruptions. Fixed-name replacement remains held for owner approval. |
| 265–292 | Independent emergency route, old and new probes, clock, release and cleanup | Emergency test and closeout. No operator timer script. |
| 294–end | Laptop and Pod access, named reader, CI submission and original report | Book workloads and run, #70 and #71. |

## Approval record

Record privately the exact descriptor, independently checked API, UID,
dedicated context, embedded CA, three-node inventory, namespace ownership,
StatefulSet, Pod and volume UIDs, package phase and predecessor. Name the
operator and the Storage, Operations and Argo authorities for each role.
Include the maintenance window, both routine interruptions, emergency
cutover, sync hold, continued containment, who revokes and who releases
containment. One person may hold all roles. Record each decision separately.
Root create and sync remain distinct. The former assignment to Izanagi on
`perfeng/checkout-439` is historical only.

**Transfer sign-off on this revision** — Storage pending, Operations pending.
Each records the reviewed commit, decision, date and changed obligations
in #8. Preserve holds on disagreement. No real values or private paths
belong in that record.

## Custody

Use a fresh private session on encrypted storage and an independent durable
journal. Verify the approved source and its host identity. Pin Storage's
verification key independently. Authenticate a signed manifest binding target,
UID, descriptor, phase, predecessor, version and ciphertext digest before
decryption. Validate matching scoped server, bootstrap, publisher, reader and
runtime material. Preserve unaffected identities. Rehearse independent
offline access and separate unlock custody before taking service offline.
A missing or stale grant stops activation. Deny an out-of-scope package
without changing destination identity or contents.

## First delivery

At each deadline check the exact missing row and owned namespace. Use the
qualified writer for that object only. Preserve UID, object version, owner
proof and attempt. On conflict or lost reply observe the original effect
from a fresh process. Stop for foreign or ambiguous state. After separate
foundation approval and readiness, verify kind, namespace, scope, owner and
digest of the retained preparation ConfigMap and bucket Job. Create once,
observe completion and prove bucket access independently. Never resubmit
a completed Job or infer absence from a failed read.

## Access controls

Reuse an exact policy match. Hold on conflicting bytes. Only confirmed
absence and approval permit one conditional write. Drop its reply and recover
from independent exact readback without another write. Compare size, digest
and bytes with Packaging. Exercise reporting and a bounded restricted read.
Require an authorized writer control and an explicit reader write denial on
equivalent vacant sibling keys, then independently verify absence and the
unchanged original. Use a separate equivalent fixture if the grant covers
only the baseline. Never broaden it for a probe.

## Routine interruptions

Before each outage reserve Argo exclusion, check root and child operations,
drain affected Jobs and verify approval, identity and the matched package.
Manual sync settings alone are insufficient. Keep the descriptor fixed.
Only after owner approval, stop the single replica, observe Pod termination
and preserved PVC, replace only the approved immutable UID with its
precondition, and verify the new UID and version. On uncertainty hold and
observe before another effect. Restore one replica and verify new Pod,
original StatefulSet and PVC, readiness and exact policy through the Service. Record Service identity. Reconnect
any tunnel to the verified replacement before interpreting results. Use the
same endpoint for both probes. Resume only from the last owner-verified state.

First allow both scoped versions. Interrupt migration before every client
switches. Resume using recorded versions, drain and replace affected clients
by UID, and restart consumers that read environment variables. Never replay
completed Jobs. Prove the replacement writer and restricted reader controls.
Repeat the outage with final configuration excluding the old version.
Test a paused superseded writer and reconcile outstanding effects.

## Emergency test and closeout

Pre-test and timestamp the old reader's exact read. Withdraw normal delivery,
prove retrieval fails with API and Service still available, and start a fresh
session without cached normal access. Persist the monotonic start on the same
host and boot at authorized revocation, before any recovery or waiting.
Use only the independent post-rotation package and trust. Exclude the retired
key immediately and throughout recovery. Keep the old profile isolated for
the negative probe. Rebind the route and use separate fresh outputs.

Within **15 minutes**, require explicit retired-reader rejection and current
exact-byte success through the same Service on the same object. Record both
times and the last old success. Independently compare original bytes. Measure
downtime separately. Ambiguity, transport failure, isolation or a missed
deadline fails the test. Maintain containment until verified recovery and
Operations release. Record late recovery separately.

Verify rollback preserves the authorized credential, incompatible layouts
stop before mutation and pruning retains all live or supported references.
Recheck trust and grants before resumption. Dispose of decrypted staging
material and caches under approved custody. Retain sanitized release, target,
consumer, timing, approvals, effects, retries and help evidence. Correct
and repeat any step requiring interpretation before claiming rehearsal.
