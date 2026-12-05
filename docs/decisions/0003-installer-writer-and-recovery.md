# ADR 0003 — Authorize one installer writer and recover its recorded intent

Proposed for review by Deploy, Operations, Infrastructure and the affected domain owners.

## TL;DR

Operations registers one Kubernetes Lease per target. The Lease identifies the authorized writer tenure and the head of its journal. Before a domain write, the installer commits value-free intent and verifies the head. A fresh process reads the journal from the target. An uncertain effect requires observation or an authenticated owner decision.

## Authority and takeover

Each tenure has a distinct, revocable principal. Losing renewal stops dispatch. Before granting a successor, Operations withdraws the old principal's write permissions at every affected destination, drains in-flight effects and demonstrates denial. Lease expiry alone cannot grant authority. The pinned V1 installer uses a local directory lock, so cutting over a V1 target requires fencing its original writer explicitly.

## Recovery and bytes

The writer preserves exact journal bytes locally using file and directory fsync, publishes the same immutable bytes to the target, and advances the Lease head by resource-version compare-and-swap. A pending intent discovered on restart permits observation. Repeating the operation requires proof of no effect and fresh authorization. Independent owners retain their existing resolution roles.

The native preparation issuer binds the descriptor, selected member and approved attempt. Preview and submission share one canonical JSON buffer. Bind its SHA-256 to the approved intent and forward that buffer once to the registered API. For secret-bearing operations the journal contains only approved non-secret identity and version evidence.

## Review and implementation

Operations and Infrastructure must accept the grant, fencing and takeover path. Domain owners must accept the evidence and independence requirements for their effects. Deploy owns the shared implementation and fault matrix in [#19](https://github.com/stanimirivanov/perfeng-deploy/issues/19). The design issue tracks the record schemas, transition examples and conformance cases for review. [Issue #18](https://github.com/stanimirivanov/perfeng-deploy/issues/18)
