# ADR 0003 — Authorize one installer writer and recover its original attempt

**Proposed.** Operations, Infrastructure and the affected domain owners must review the feasibility gates below before acceptance. The [candidate record specification and executable vectors](https://github.com/stanimirivanov/perfeng-deploy/issues/24) can change with the outcome.

## Context

A named preparation Job can be accepted while its acknowledgement is lost. V1 keeps the attempt in a private journal and asks an independent owner to resolve it. Its directory lock works only for installers using that directory. A second laptop, a restored control plane or a storage request that outlives its caller changes what a new installer can establish. The release identifies the approved bytes. Operations grants the right to act on a particular target. [V1 resolution](https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/scripts/named_install_preparation.py#L174-L232) · [Deployment ownership](0001-deployment-ownership.md)

## Decision by effect

Use native destination guarantees first. Keep a single recovery contract
across callers. [#19](https://github.com/stanimirivanov/perfeng-deploy/issues/19)
owns its implementation and fault runner. #20 reads prerequisites, #21 owns
native preparation and #84 owns policy publication. None may use a local
lock as a second source of write authority.

### Root Application (#82)

Use the [guarded named CREATE](../installer-procedure.md#create-the-approved-checkout-root-with-sync-held).
Operations retains the approved absence preview and exact conditional policy
replacement under the registered target. Bind the release, API and CA,
cluster and AppProject UIDs, creator UID, desired root and guard UIDs and
generations. Infrastructure grants only the dedicated
`argocd/checkout-root-creator` ServiceAccount the scoped create. The API
server enforces name uniqueness and the Deny-bound admission policy checks
the creator UID, spec and owner reference. Keep the owner alive and protect
against update, deletion and name reuse. Sync is a separate decision.

A registered independent observer recovers the root UID, owner reference,
desired fields and continuous guard from the API. Require zero children,
checkout namespaces and sync operations. A matching root ends recovery with
zero sends. A lost reply with no verified effect stops that invocation.
Only the same current authorization and uninterrupted guard permit another
named CREATE on observed absence. Concurrent or paused requests can race
but only one root can persist. Count requests separately from effects.
A foreign root, changed or recreated guard, expired authorization or uncertain
ownership stops the installer. Operations reconciles before any change of
writer. This invariant does not extend to Jobs with external effects.

### Storage (#130)

The [seven first-write decisions](e3-first-write-mutation-set.md#effect-decisions)
control the exact names, grants, prerequisites, evidence and recovery owners.
All seven are **held**. No grant follows from merging this ADR. Carry forward
only rows co-approved by Storage and Operations on the same immutable record.
The [4.58 selection and signed SOPS/age candidate](0005-storage-credential-delivery.md)
supply qualification evidence. Before decryption verify Storage authority,
expiry, ciphertext binding, recipients, opaque version, target, destination
and descriptor. Compare the decrypted scope privately. Neither possession
of the recovery key nor a successful stage check authorizes a write.

| Effect and disposition | Proposed authority | Independent recovery and stop |
| --- | --- | --- |
| 1 · Hold · server Secret | Foundation writer, initial CREATE of `perf-platform/perfeng-s3-server-auth-v3` | Require original-attempt linkage plus Storage confirmation of the private server configuration on the observed UID and resourceVersion before foundation sync. |
| 2 · Hold · bootstrap Secret | Preparation input writer, initial CREATE of `perf-platform/perfeng-s3-auth` | Same identity checks with the bootstrap grant version. Block the Job on mismatch. |
| 3 · Hold · reporting Secret | Runtime input writer, initial CREATE of `perf-generators/perfeng-s3-uploader-auth` | Same checks with the restricted reporting grant. Block runtime on unresolved policy or Run access. |
| 4 · Hold · preparation ConfigMap | Deploy preparation writer, immutable named CREATE | Exact owned reuse costs zero writes. Compare UID, immutable flag, annotations and entire data. Operations resolves collisions or missing attempt linkage. |
| 5 · Hold · bucket Job | Deploy preparation writer, one attempt-bound Job CREATE after 2 and 4 | Deploy and Operations verify original UID, owner and approved fields. A missing or replaced Job holds. Resolve 6 separately before a new attempt. |
| 6 · Hold · artifact bucket | Original Job's scoped bootstrap principal, CreateBucket after definite absence | Storage correlates service ownership and accepted request with the original Job and Pod. Existence alone cannot attribute creation. |
| 7 · Hold · baseline policy | Separate Storage publisher, one conditional PutObject with `If-None-Match: *` at the selected key | Distinct reader recovers exact bytes by GET. Storage needs separate service evidence for authorship. Absence, conflict or missing evidence never permits automatic replay. |

For 1–3 Storage resolves the grant and Operations resolves target ownership.
Keep obligations 5 and 6 bound before submitting the Job because it can run
before the reply arrives. Kubernetes revocation cannot fence an S3 client.
For 6 and 7 require destination denial of the previous identity, complete
in-flight accounting and an independent positive control on the same service.
Otherwise contain. Composite runtime credentials, replacement, rotation,
emergency cutover, rollback and retirement need separate decisions.

## Shared contract for effects without a sufficient native invariant

**Proposed, disabled.** Review by 8 January 2027 or before accepting the
first preparation writer, whichever comes first. Require a measured failure
of the simpler destination guarantee before adding a service, validator or
workflow engine. The [#24 candidate](https://github.com/stanimirivanov/perfeng-deploy/pull/26)
is an experiment. Its schemas and generated examples need independent review
against a real operation before adoption. No generic journal is required
for the root invariant above.

| Principal | Allowed responsibility | Boundary |
| --- | --- | --- |
| Operations | Register Deploy mode, protected namespace and anchor UIDs, target epoch, authority and evidence locations. Freeze and transfer tenure. | Cannot resolve a domain effect on the owner's behalf. |
| Infrastructure | Enforce admission, scoped RBAC, audit continuity and withdrawal. | A Lease alone cannot stop a paused sender. Hold if protected field changes cannot be enforced. |
| Tenure-specific writer | Claim or renew by resourceVersion CAS, publish immutable records and advance the matching head. Send only the authorized effect. | No self-transfer, receipt issuance, history edits or unrestricted credentials. |
| Registered observer and domain issuer | Read independently and issue a resolution in the protected owner scope. | Verify issuer authority independently of record content. No writer grant. Require a separate issuer where independence is mandatory. |

Resolve one registered `coordination.k8s.io/v1` Lease by namespace, name
and UID from a fresh process. Verify cluster UID, epoch and Deploy mode.
The anchor binds writer mode, generation, holder session and committed head.
Require resourceVersion comparison and protected admission on every renewal,
head advance and transfer. A writer may advance only its active tenure.
Resolve the head by digest in the registered namespace and walk predecessor
digests back to the enrolled starting record. Verify exact bytes, sequence,
registrations, tenure changes and authorizations before trusting an outcome.
Stop on foreign, missing or recreated anchors and incomplete history.
A V1 writer cannot observe this Lease. Operations must drain, revoke and
verify its denial at every destination before fresh enrollment. Leave prior
records and legacy operations with Environment.

### Record and byte requirements

Use the following required bindings for the candidate records. Reject
unknown versions, missing fields and incompatible combinations. Resolve
references against authenticated registration and immutable evidence.

| Record | Required bindings |
| --- | --- |
| Intent | Version, registration and epoch, cluster and anchor UIDs, generation, principal and session, descriptor, stage, attempt, operation, authorization, predecessor head, destination, observed predecessor and intended successor identity/version. |
| Outcome | Same attempt and tenure, intent digest, prior head, disposition, observed UID or service version and independent evidence references. Persist before advancing. |
| Resolution | Version, unique decision ID, registered issuer and role, target and anchor UIDs, epoch, original generation, descriptor, attempt, step, intent digest, current head, observations, evidence references, decision and matching successor or no-effect proof. |
| Transfer | Resolution context plus Operations authority, old and new generations and principals, fence, denial and drain evidence. Preserve any pending original intent across transfer. |

For the candidate, authenticate an immutable decision through a protected
issuer namespace where only the registered role can create it. Verify the
issuer grant independently. A role string in a receipt cannot establish it.
A lone operator lacking an independent issuer must retain containment.
Use private, immutable owner custody and authenticated access for the
registered recovery owner. Retain the exact receipt bytes, verify their
digest and consume once through the matching head CAS. Never include Secret
bodies, credentials or their derived digests. Use opaque versions and owner
references. Do not copy private evidence into public records.

For a proposed #21 native request verify the retained member digest first.
Apply only authorized attempt metadata. Reject duplicate keys, floats,
non-finite values and unsupported numbers. Use sorted string keys, signed
64-bit integers, compact separators, ASCII escapes and one final LF encoded
as UTF-8. Hash and preview that single buffer. The retained indented JSON
profile and request profile have different digests. The [pinned candidate vectors](https://github.com/stanimirivanov/perfeng-deploy/blob/8eda18079bea6e9ee4af073a10e2e69847992531/docs/specifications/installer-writer-records.md#commit-dispatch-and-recover)
cover retained bytes and request bytes before and after the attempt annotation. Require a one-shot broker with the verified TLS
connection, exact method, path and binary body, no redirects and no transport
retry. A raw POST must match the captured preview byte for byte. Test each
adapter independently before adoption. This does not change existing encoders.

### Transitions and fault matrix for #19

For every row parameterize by effect, registration, tenure, attempt, fault
boundary and observed destination. Use fresh processes with disjoint filesystems
sharing only the recording API. Count coordination calls, domain requests,
persisted effects and unbound requests separately. Require zero unbound
requests everywhere. Refusals send no further domain requests. Verify the
current head and read the destination independently on every success.

| Starting state and event | Permitted result | Negative control or interrupted result |
| --- | --- | --- |
| Registered and idle, simultaneous claim | One acknowledged CAS winner, zero domain sends | Conflict, ambiguous CAS, foreign registration or lost renewal stops dispatch. Expiry only starts investigation. |
| Claimed, prepare intent | Serialize once, fsync a new private file, publish atomically without overwrite, fsync its directory, publish identical immutable API bytes by digest, CAS and verify the head and independent witness | Crash or I/O error immediately before and after each barrier, torn bytes, detached record or stale head yields zero sends. A committed intent without a reply requires observation. |
| Committed, original sender still active | Only the live process with acknowledged CAS and current grant may send once. One successful request produces one verified effect. | Pause before send, interrupt during send or lose acknowledgement. Reconstruct from the API and observe only, even when absent. |
| Pending, outcome observed | Bind the original effect and commit outcome before advancement | Interrupt before or after outcome publication or head update. Recover the committed result or hold. Never resend. |
| Pending, independent resolution | Confirm the exact successor, confirm no effect after authoritative absence or unchanged predecessor plus no external effect, or continue containment | Reject forged, wrong-role, stale or reused receipts, wrong UID, generation, attempt, head or successor, and foreign state. No-effect closure needs fresh authorization for a new attempt. |
| Frozen, transfer | Withdraw every grant, prove denial and drain, resolve outstanding effects or carry them forward for observation only. Operations binds the transfer to the observed head, CAS advances generation, then enable the successor. | Resume the paused old writer after transfer and require denial. Missing evidence, changed server or ambiguous transfer keeps both writers disabled. |

For example, freeze generation 7 at head H, keep the successor disabled,
deny the old principal and account for every accepted request. Operations
authenticates the 7 to 8 transfer at H. Verify the committed successor head
and witness before enabling generation 8. Its first action on an inherited
intent is independent readback. A receipt issued for H cannot authorize
another advance after the head changes.


## Alternatives and surviving effects

| Alternative | When to use it |
|---|---|
| Declarative resource or conditional write | Prefer create-if-absent, exact reuse and UID/version preconditions. On a conflict or lost reply read back the authorized object. External side effects can still require owner evidence. |
| Argo operation state | Use it for Application reconciliation, diff and sync evidence. It does not record an external S3 write or the database outcome of a native Job. |
| Deterministically named Job | Keep the stable attempt name, owner and existing terminal evidence. A missing Job or a new UID leaves the original effect unresolved. |
| Workflow engine | Reconsider if an already qualified engine supplies durable recovery and reduces operator work. It adds bootstrap and availability obligations and still needs destination fencing. |
| V1 lock with one operator | Retain it for V1 targets under existing custody. Two directories or a lost laptop lack a shared lock. |

## Feasibility and rehearsal

The [root tests](../../tests/activation/test_root_create.py) exercise lost
acknowledgement, ownership and guard drift. [#87](https://github.com/stanimirivanov/perfeng-deploy/pull/87)
records disposable recovery. [#25](https://github.com/stanimirivanov/perfeng-deploy/issues/25#issuecomment-7659494642)
observed two outstanding requests after a fresh 403. Pairing RequestReceived
and ResponseComplete by audit ID for the dedicated UID produced a 201 and a
409 before independent readback. Require continuous blocking audit on that
single API server from before grant, no missing events and no remaining
requests. This qualifies only the scoped Secret CREATE drain. HA, log gaps,
service-side drain and general takeover remain unproved. The matrix above
defines the tests still required for qualification.

| Mechanism and owner | Laptop evidence and required next proof |
|---|---|
| Bytes and broker — Deploy | Real pinned kubectl 1.35.0 and V1 loopback broker forwarded the reviewed bytes once to a recording destination. The retained member and both request vector digests reproduce with the Deploy encoders. Require a real selected operation under #24. |
| Journal and registration — Deploy and Operations | One real file/directory fsync, immutable API copy, Lease head update and fresh-process byte readback passed after loss of the local file. Complete V2 reconstruction and historical registration are proposed. Inject interruption at each persistence barrier with disjoint filesystems. Compare against a simpler authenticated registration before retaining revision objects. |
| Lease — Deploy and Infrastructure | Two clients on a real disposable v1.35.0 API server used the same resourceVersion. One update committed and the other returned Conflict. Exercise a paused holder and grant transfer separately. |
| Admission — Deploy and Infrastructure | v1.35.0 rejected undeclared SHA-256 and arbitrary ConfigMap-get functions. Native policy has request data and configured parameters. Full record hashing and dynamic lookup need an external verifier or a simpler invariant. An unavailable matching webhook with failurePolicy=Fail denied a real update and left the Lease readable. A working validator remains unproved. Deploy would build and maintain the product checks. Infrastructure must explicitly accept installation, certificates, availability, upgrade and recovery. No acceptance or usable validator means no protected transition. [Pinned CEL libraries](https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/apiserver/pkg/cel/environment/base.go) · [Admission spike](https://github.com/stanimirivanov/perfeng-deploy/issues/25) |
| Storage fence and audit — Storage with Deploy | On the retired 4.45 fixture, removing a synthetic principal from the file left its immediate request authorized. Restart rejected its read and write while the successor succeeded. Both an untouched key and an accepted PUT followed by DELETE yielded 404. The chart mounts a read-only config with IAM disabled. On a replaceable fixture file, ten post-SIGHUP probes still accepted the old identity. The optional audit emitter is asynchronous and warns on delivery errors. Complete audit, in-flight drain and the 15-minute bound remain open. Require service evidence for each surviving mutation, or restrict that adapter and contain the unresolved effect. [Chart invocation](https://github.com/stanimirivanov/perfeng-environment/blob/8a61a8e02733dc90214bc94eca9de36f7862a3ae/charts/seaweedfs/templates/statefulset.yaml#L48-L62) |
| Resolution and activation — Operations and domain owners | Exercise independent scoped credentials for ambiguous outcomes, stale receipts and receipt reuse. Qualify per-tenure principals and interrupted activation last. Distinct processes on one host simulate only part of partitions and clock skew. HA control-plane recovery, real federation and production storage durability require representative environments. |

**M3 exit.** Run the shared fault matrix on an authorized disposable target through the selected production paths, including a real fence and a same-service positive control. Use injected faults for lost replies and interrupted writes. Treat federation or HA as prerequisites wherever a selected mechanism relies on them. Keep non-qualifying exploration, the qualified T2 run and Environment #443 independent. [Matrix owner](https://github.com/stanimirivanov/perfeng-deploy/issues/19)

The [exploration log](https://github.com/stanimirivanov/perfeng-deploy/issues/8#issuecomment-7442312632) records the failed readiness assumption, retries and data-path controls. The [admission probe](https://github.com/stanimirivanov/perfeng-deploy/issues/25#issuecomment-7442315473) records API results and the remaining cross-object check.

## Consequences and retention

The target journal and its Lease share the etcd failure domain. Restoring both can make an old, internally consistent head appear current while external effects persist. Before dispatch, require an independently retained witness for the target epoch and committed intent/head outside that restore domain. Operations and Infrastructure must qualify its monotonicity and close the crash windows. A missing witness, divergent head or restore freezes all writers. Fence the old tenure, compare the archived chain and reconcile external effects with the domain owner before a new grant. An etcd restore is never permission to replay.

Operations retains exact journal, registration and receipt bytes plus their issuer bindings in access-controlled storage outside the target. Before teardown, verify archive readback and custody from a fresh process. Keep every object reachable from a supported release, open attempt, owner decision or required audit history. Archive and verify terminal history before separately authorized garbage collection. Operations and the domain owner set the retention period and disposition before enrollment. An unavailable archive or unresolved effect blocks teardown and collection. The independent witness adds a production prerequisite if this design survives the spike.
