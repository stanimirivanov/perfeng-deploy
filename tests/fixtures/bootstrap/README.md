# Synthetic bootstrap distribution

Offline qualification only. The original installer-provenance fixture remains
unchanged. This independent copy uses explicit empty-config Argo artifact
types. The workload descriptor changed, then the enrollment Applications,
payload index, root, handoff and release descriptor were regenerated to match.

The descriptor is
`sha256:155758461c94d72cff9477c69278324c809ede1858c92d9eee8133c187d6eea5`.
The signed subject and unchanged synthetic builder materials are checked by
the Go reader and pinned Cosign 3.0.2. The test CA, leaf and transparency
keys were ephemeral. No private material is retained. The test harness checks
the public root against its separate digest and stages it in enrollment.
It supplies a distinct synthetic approval and detached proof manifest per
session. No hosted identity or real release is established.
