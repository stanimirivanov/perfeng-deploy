# ADR 0002 — Derive the operator handoff from the installed selection

Accepted on 2026-12-04 by the project owner.

## Context

Two installation guides independently described the inputs required by the same SeaweedFS chart. One omitted its server authorization Secret. The chart fixture supplied that Secret and the preparation fixture started with a Ready server. Both could pass while a fresh installer lacked a prerequisite.

## Release publication

CI and the installer use one immutable Deploy selection. Follow its root through every reachable pinned Application, rendering its effective values, overlays, target settings and namespace. Include selected native preparation and runtime consumers. Incomplete rendering, unresolved reference semantics, or missing delivery classification blocks publication. Report the affected consumer and the action needed to proceed.

The Deploy commit identifies build inputs. The operator selects a release by the SHA-256 digest of its descriptor bytes. Build the target-specific payload once, retaining plain manifests, Application boundaries and the separate installer-owned preparation outputs. Generate the handoff from those stored files. The descriptor binds the payload index, delivery policy, enrollment root and resulting handoff. Compare verified stored releases directly. Changing target settings or any bound bytes yields a distinct release identity.

M1 distributes and authenticates the descriptor and payload. M2 qualifies Argo reconciliation and approved native preparation against those same bytes. Keep artifact references acyclic: publish workload content before creating enrollment objects that refer to its digest, then bind those objects in the descriptor. The local bundle preserves the original enrollment topology for that transition.

The generated release-bound inventory is the operator handoff. Derive each object, namespace, consumer and explicit key from the render. A whole-object reference establishes an object requirement. Additional required keys need a versioned consumer contract. Preserve optionality. Classify delivery roles, stages and procedures declaratively. An input is external if the release cannot supply it by first use. A controller counts as a producer only when its ordering and observable readiness condition establish timely delivery.

Publish requirements in delivery order with the responsible role and supported procedure. CI exercises the same publication path and checks the operator-visible result against independent expectations. The NEW-01 regression changes the selected SeaweedFS chart and also removes its delivery classification. Compare responsibilities across releases, including changed keys, owners, earlier deadlines and removals. Check retained releases and targets before separately approving retirement or cleanup.

## Destination-cluster secret delivery

Publish value-free delivery declarations and resolve credential values at the destination cluster, outside release rendering and Argo CD manifest generation. The generated handoff identifies the consumer, required object and keys, responsible role, deadline and value-free verification, including when a controller delivers the input. If store authentication fails and the required Secret is unavailable, the installer must identify the unmet prerequisite before the consuming stage.

[T2](https://github.com/stanimirivanov/perfeng-deploy/issues/8) evaluates External Secrets Operator (ESO) for the pinned storage consumers. Evaluate supported short-lived identity first. Where credentials remain necessary, evaluate ESO with a concrete backend and a scoped bootstrap identity available before SeaweedFS starts. Rehearse the full path with one authorized operator under production starting conditions. Selecting a mechanism for other secret consumers requires evidence for their own lifecycles.

If T2 selects ESO, the external store and its bootstrap trust are prerequisites for target qualification. Operations identifies the store operator, the authority granting access and how the target obtains its initial identity independently of SeaweedFS. One authorized operator must be able to verify that trust path after namespace enrollment and before foundation sync. Exercise the same path with synthetic credentials in the demo. Backend selection remains open.

If ESO is selected, Infrastructure installs and operates the controller and qualifies its CRDs and namespace access. Operations authorizes the target’s store access. Deploy owns the value-free Perfeng delivery declarations and verifies delivery before first use. Perfeng release upgrades and rollbacks leave the shared controller under Infrastructure ownership. Exercise this division of responsibility on the demo target.

T2 verifies the scope of delivery authority with two synthetic store entries. Deliver the approved entry, then change only the declaration’s reference to an entry outside the target’s authorized scope. Require an authorization denial and verify that the destination Secret remains unchanged.

During a store outage, a running workload may continue with its last delivered credential while expiry and revocation policy permit its use. Explicit revocation takes precedence. T2 interrupts store access after successful delivery, verifies preservation of the existing Secret, and shows that fresh activation or rotation stops when current authorization cannot be established. One authorized operator must be able to resume after access returns.

Before recommending a mechanism, T2 must rotate synthetic credentials through the running storage consumers. Demonstrate that the policy writer can write with its replacement, the restricted reader can still read and is denied a write, and the retired credential is rejected after cutover. Record the operator actions and any service interruption, including an explicitly approved restart if required.

Interrupt routine rotation after the server accepts the replacement and before every required client has switched. One authorized operator must be able to resume using value-free evidence of which credential each consumer can use, complete the cutover and verify retirement of the old credential. Retire it only after confirming the required clients have switched. In an emergency, the agreed revocation deadline takes precedence. Record any resulting interruption.

Release rollback preserves the currently authorized credential version. Verify compatibility with the earlier release before changing the target. If its Secret layout is incompatible, stop before mutation and identify the decision required from Storage and Operations. A rollback must never restore a revoked credential.

Before rehearsal, Storage and Operations agree on the maximum time from authorized revocation until the storage service rejects the credential, including during a store outage. In T2, interrupt delivery, revoke a synthetic credential and measure the interval at the service. Compare the observed interval with the agreed limit when evaluating credential lifetime and emergency cutover.

The descriptor binds the required Secret, keys, consumer and delivery authority. Changing any of these requirements produces a new descriptor digest. Rotating a value under the same approved requirements preserves the release identity. T2 exercises rotation with the same release selected and retains value-free evidence identifying the credential version the consumer accepted.

Removing a delivery declaration, including through Argo pruning during an upgrade, preserves the credential until Storage and Operations verify that dependent consumers have retired and authorize deletion or revocation. Include running Jobs and supported rollback releases in that check. Emergency revocation remains available while consumers still depend on the credential.

## Production installation and rehearsal

Start with a qualified Kubernetes cluster and an authorized operator. A demo may use synthetic credentials and a disposable target. Exercise the intended production credential source, delivery mechanism, approvals and recovery procedure. Justify and rehearse every additional identity or secrets service, including its availability during bootstrap.

Evaluate the real storage server, bootstrap Job, policy writer and restricted reader before selecting a credential mechanism. Test whether short-lived workload identity can eliminate shared material. If matching material is required, evaluate deriving the server and client inputs from one authorized source with distinct scopes. Base the production decision on a working storage rehearsal. Among mechanisms that meet the access, revocation and rehearsal requirements, select the one with the lowest demonstrated operating burden. Compare operator provisioning steps, services the platform team must run and work needed to recover from an outage or interrupted rotation. Record the evidence and rationale in the T2 decision.

T2 may eliminate a candidate before a live rehearsal when pinned evidence identifies a required flow it cannot support. Record the consumer, revision, limitation and what would have to change. Rehearse the leading viable candidate end to end. Rehearse another only when an unresolved difference could change the choice.

The destination-delivery design discussion closed on 2026-12-05. Issue #8 owns the remaining owner inputs and empirical decision, including the revocation deadline and the choice of mechanism and, where applicable, backend.

Storage and Operations approve the target-specific writer. One authorized operator must be able to follow the procedure while honoring any independent approval. Validate required keys through the authorized provisioning path before submission. Retain value-free evidence bound to the target and current object identity. A metadata-only read proves existence. Before foundation sync, after namespace creation, refuse missing inputs or key evidence, wrong ownership and ambiguous state. Identify the affected consumer and the approved remediation. After a lost acknowledgement, resume only on verified matching identity or seek explicit owner resolution. Preserve retained credentials throughout.

Qualify the shipped installer on a fresh target supplied with exactly the published inputs. Observe SeaweedFS Ready, an authorized write, a successful restricted read, a denied write by the reader and unchanged original bytes. Retain sanitized release-bound evidence. The narrower credential rehearsal informs the production decision. The integrated rehearsal establishes that the installer can deliver it.

## Findings and cutover

Track each confirmed defect in the [findings ledger](../../tasks/findings.md) under a stable ID. Keep causal evidence in the issue, PR and commit, and preserve the failure in a named regression test. Each implementation issue closes on its own evidence. Close a finding only when its prevention check and required operational evidence demonstrate the fix.

Environment retains its approved targets, installer and V1 evidence through owner-approved cutover. Independent installer acceptance, the authenticated Run and original report, and policy B promotion retain separate acceptance evidence. [Ownership decision](0001-deployment-ownership.md) · [Qualification milestones](../../tasks/plan.md)
