# ADR 0001 — Own the installable Perfeng distribution

Accepted on 2026-12-04 by the project owner.

## TL;DR

Perfeng Deploy owns the operator's release and the journey from a qualified cluster to verified product behavior. A transfer of live authority requires evidence from a fresh target and an explicit cutover for the affected operation.

## Context

Environment ADR 0004 grouped contributor workspace composition, release selection and end-to-end acceptance in one repository. The named checkout exposed a gap between successful checks. Substrate verification ended ready for root activation. The preparation fixture then supplied the synced root that the installer needed to produce. A separate checkout profile in the shared provider also embeds Perfeng scheduling labels. A change to product placement can therefore require a provider release. [Earlier decision](https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/adr/0004-separate-kubernetes-infrastructure.md) · [Fixture transition](https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/tests/test_named_preparation_book.py#L281-L305) · [Existing provider profile](https://github.com/stanimirivanov/k8s-infrastructure/blob/e0d3cfa938b0d408e149345185582f811c57ec90/clusters/local-kind/kind-perfeng-checkout/main.tf)

## Decision

| Owner | Authority |
| --- | --- |
| Perfeng Deploy | Publish the immutable release descriptor, target requirements, overlays and root. Deliver enrollment, reviewed activation, preparation, recovery, upgrade, operator instructions and installation acceptance. |
| Infrastructure | Provision and qualify the substrate, install shared controllers and enforce target registration, state protection, saved-plan approval and UID-bound lifecycle. Accept bounded consumer requirements. |
| Perfeng Environment | Maintain contributor workspace composition and the shared project roadmap. Own any required legacy deployment, historical verification and interrupted legacy resume through reviewed cutover. |
| Kubernetes Packaging and component repositories | Publish versioned charts, runtime bundles, images and their configuration and migration contracts. Deploy selects those published inputs. |
| Operations and domain owners | Authorize changes, supply scoped private inputs and independent observations, resolve ambiguous effects and retain custody of state and credentials. |

A release descriptor binds exact component and composition revisions, artifact digests, prerequisites, and installer/book version after source commits exist. Deploy composes the manual enrollment root and installer-owned preparation from versioned manifests and pinned component inputs. Environment can supply pinned declarative workload inputs. Argo CD reconciles the selected workload graph. First root creation and root sync have separate approvals. The next stage consumes the observed resources from that transition. Install and resume preserve a single active installer.

We considered keeping deployment in Environment and extracting the workspace. A dedicated distribution gives operators an independent release and lets the new procedure earn acceptance alongside existing installs. Moving the provider lifecycle would duplicate state protection. Combining distribution with Kubernetes Packaging would couple artifact publication to target activation.

## Cutover

For each operation identify the current caller and writer, qualify the replacement on a fresh registered target, designate its owner and retire the superseded route for migrated targets. Preserve historical releases, locks, exact V1 receipt and journal bytes, and access to their original verification and resume paths in Environment. Deploy owns recovery of writes made by the new installer under #21. Existing targets require separate owner review before switching writers. Private evidence, credentials, OpenTofu state and saved plans stay in their approved custody.

The local OpenTofu profile experiment established only a configuration-level separation. Provider qualification must still demonstrate compatible planning, registration and behavior with another consumer. The milestone plan defines the proof required before rollout.
