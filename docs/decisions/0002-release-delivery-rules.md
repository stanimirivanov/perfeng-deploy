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

## Production installation and rehearsal

Start with a qualified Kubernetes cluster and an authorized operator. A demo may use synthetic credentials and a disposable target. Exercise the intended production credential source, delivery mechanism, approvals and recovery procedure. Justify and rehearse every additional identity or secrets service, including its availability during bootstrap.

Evaluate the real storage server, bootstrap Job, policy writer and restricted reader before selecting a credential mechanism. Test whether short-lived workload identity can eliminate shared material. If matching material is required, evaluate deriving the server and client inputs from one authorized source with distinct scopes. Base the production decision on a working storage rehearsal.

Storage and Operations approve the target-specific writer. One authorized operator must be able to follow the procedure while honoring any independent approval. Validate required keys through the authorized provisioning path before submission. Retain value-free evidence bound to the target and current object identity. A metadata-only read proves existence. Before foundation sync, after namespace creation, refuse missing inputs or key evidence, wrong ownership and ambiguous state. Identify the affected consumer and the approved remediation. After a lost acknowledgement, resume only on verified matching identity or seek explicit owner resolution. Preserve retained credentials throughout.

Qualify the shipped installer on a fresh target supplied with exactly the published inputs. Observe SeaweedFS Ready, an authorized write, a successful restricted read, a denied write by the reader and unchanged original bytes. Retain sanitized release-bound evidence. The narrower credential rehearsal informs the production decision. The integrated rehearsal establishes that the installer can deliver it.

## Findings and cutover

Track each confirmed defect in the [findings ledger](../../tasks/findings.md) under a stable ID. Keep causal evidence in the issue, PR and commit, and preserve the failure in a named regression test. Each implementation issue closes on its own evidence. Close a finding only when its prevention check and required operational evidence demonstrate the fix.

Environment retains its approved targets, installer and V1 evidence through owner-approved cutover. Independent installer acceptance, the authenticated Run and original report, and policy B promotion retain separate acceptance evidence. [Ownership decision](0001-deployment-ownership.md) · [Qualification milestones](../../tasks/plan.md)
