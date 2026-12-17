# E3 first-write mutation set

**Status — Entry 1 authorized for the isolated #170 test only. All enrolled operations remain held.** Storage owns
this record and Operations co-approves its exact mutation scope. The seven
entries below give [#130][issue] the scope and evidence needed for a decision.
Storage and Operations record **approve**, **revise**, or **hold** for each
entry against the same immutable revision. Entries explicitly approved
by both owners enter the candidate scope for [#18][writer]. An entry stays
on hold while its scope needs revision or its evidence remains unresolved. Target execution has
its own authorization and qualification gates.

The [#166 comparison](0005-storage-credential-delivery.md) recommends SOPS/age
for qualification. This record uses the signed SOPS/age candidate on the reviewed
4.58 image. The test grants no standing authority to install on another target. The composite
Control Plane runtime Secret requires a separate Database and Storage decision
under #8 beyond these seven effects.

## E3 input and consumer authority

Storage prepares a target-specific matched server configuration and client
inputs under one opaque, independently assigned package version. Storage
encrypts the package with SOPS for the enrolled operator and independent
recovery age recipients. Keep the versioned ciphertext in private distribution
and an independently accessible copy under separate custody. Operations
enrolls the trusted Storage verification key independently of that channel,
the exact recipients, registered target, scoped API writer and recovery owner.

Before decryption authenticate the expiring Storage EdDSA JWT over the exact
ciphertext digest, issuer, target, descriptor, version, destination and
recipient set. Require the registered UID and generated requirement binding.
Decrypt only the verified snapshot and compare the inner scope before use.
Exercise foreign recipients, changed ciphertext, expired authority and
out-of-scope package access with zero destination writes. Check distribution
access separately from decryption. Prove restore with normal delivery
unavailable using the current authorized version and recovery identity.
If evidence is missing or ambiguous, hold and independently confirm that the
destination UID, resourceVersion and input version are unchanged. The
authorized writer checks the exact released key sets and corresponding
grants in private. [ADR 0005][e3] · [Installer procedure][procedure]

Record the selected package issuer, opaque version, target registration
and UID, authenticated release descriptor, and generated requirement
identities at sign-off. Record each consumer's grant version, authenticated
principal and effective operations on exact resources. Keep package
contents, credentials, Secret bodies, and any value-derived hashes out of
the release, journal, receipts and published evidence. Secret evidence can
include target, requirement, object identity, attempt, issuer, opaque
version, UID, resourceVersion, and a reference to the independent owner
attestation. Keep private validation under approved custody.

| Pinned consumer | Proposed scope for owner decision |
| --- | --- |
| SeaweedFS server | Read-only mount of the immutable server configuration for the SeaweedFS container. Limit handling of the private configuration to Storage and the approved destination writer. Bind the server match table to the separate client grants below. |
| Bucket bootstrap | A distinct pair for `HeadBucket` and `CreateBucket` on `perfeng-artifacts` only. Storage records the minimum backing authorization for the existence check at the selected service, including any required bucket-level permission. |
| Baseline publisher | A distinct Storage-approved publisher using a private E3 input. Scope the supported conditional create to the exact baseline object key in entry 7. Record the service grant and how the conditional-only write is enforced. Use a distinct authorized absence/readback identity. |
| Restricted reporting | A distinct runtime pair for policy reads at the approved policy prefix and required reads and scoped writes under `runs/`. Withhold policy writes and deletes and bucket creation. Storage records the exact prefixes, operations and any necessary list permission and its granularity. Confirm the full set of due runtime consumers of the shared Secret against the release. |

The #84 fixture uses a private static pair for the publisher. The enrolled
publisher identity and private input format need a decision under #84. The
authenticated generated handoff supplies the released requirement identities
for the three Secrets below.
[Generated handoff][handoff] · [Delivery policy][delivery-policy] · [Pinned consumer evidence][e3]

## Effect decisions

For every effect, the owners record its authenticated actor, registered
target or service identity, exact allowed operation and object scope,
approval reference, and recovery authority. Bind these with release,
stage, effect and the durable original attempt before dispatch. Include the
approved writer generation and journal head once [#18][writer] defines
them. After a lost response, recover from that attempt through independent
readback. Preserve conflicting or foreign state and stop dispatch. Record
owner resolution against the same attempt and evidence before advancing.
If the owner confirms there was no effect, a later attempt still requires
fresh authorization. Uncertain absence and a timeout both keep the original
attempt on hold. Count requests and effects separately.

Each Secret grant covers one initial CREATE at its exact namespace and
name. Operations records the control that enforces that scope. A named
metadata observation confirms the object's identity and version. Require
an independent Storage attestation of the private key and grant checks
for that exact UID and resourceVersion,
together with independent evidence linking the object to the authorized
original attempt. A stage evidence token attests to its release-derived
scope. Use the original-attempt evidence separately when establishing
what happened to a write. [Stage evidence procedure][stage]

### 1. Server Secret create

- **Decision for 17 December 2026** — The operator authorized one initial
  synthetic CREATE on a fresh isolated Kubernetes v1.35 fixture under #170.
  The final target UID was `dec1b51a-84e3-474d-b903-ed18508f0f31`. Only
  `system:serviceaccount:perf-platform:perfeng-e3-secret-writer` could
  create the selected Secret after the binding denied a server-side probe.
  Use the [candidate test](../../tests/checkout_rehearsals/test_foundation_candidate_live.py)
  for the exact descriptor and the #130 issue for the audit record. The test
  used the isolated Storage issuer, version `v1`, separate operator and
  recovery age identities and a named read by `e3-observer`. The test
  process controlled both roles. It proves neither independent institutional
  custody nor a standing approval. Hold any enrolled use pending both owners'
  authenticated decisions. No replacement, takeover or second CREATE.
- **Authority and scope** — The target-authorized destination writer would
  create the immutable Secret `perf-platform/perfeng-s3-server-auth-v3`
  with released key `s3.json`, solely for the SeaweedFS foundation input.
- **Prerequisites and attempt** — Confirm namespace enrollment with
  foundation sync held, authoritative absence, approved package version
  and server match table, and the authenticated foundation requirement.
  Bind the exact Secret tuple, requirement and opaque input version.
- **Readback** — The independent observer reads the named object's UID and
  resourceVersion. Storage attests to the immutable configuration, grant
  checks and version on that exact object, with original-attempt evidence.
- **Recovery and hold** — Storage resolves private input and attempt
  evidence with Operations as target authority. An existing or unverified
  object, or uncertain absence, holds foundation sync and further writes.

### 2. Bootstrap Secret create

- **Decision** — Hold pending Storage and Operations decision.
- **Authority and scope** — The target-authorized destination writer would
  create `perf-platform/perfeng-s3-auth` with `access-key` and
  `secret-key` for the separate bootstrap pair.
- **Prerequisites and attempt** — Require the approved preparation
  requirement, enrolled namespace, authoritative absence, and the E3
  version matched to the server's scoped bucket grant. Bind the exact
  Secret tuple, requirement and opaque input version before the bucket Job.
- **Readback** — Independently match the original attempt to the named
  object's UID and resourceVersion. Storage attests to the specific version,
  released keys and bucket bootstrap grant.
- **Recovery and hold** — Storage resolves credential and attempt evidence
  with Operations as target authority. Hold Job submission for missing,
  mismatched, foreign or inconclusive evidence.

### 3. Restricted reporting Secret create

- **Decision** — Hold pending Storage and Operations decision.
- **Authority and scope** — The target-authorized destination writer would
  create `perf-generators/perfeng-s3-uploader-auth` with `access-key` and
  `secret-key` for the restricted runtime pair.
- **Prerequisites and attempt** — Require the verified run-stage
  requirement, enrolled execution namespace, authoritative absence and
  approved policy/read/write scopes matched to the active server version.
  Bind the exact Secret tuple, requirement, due consumers and opaque input
  version before runtime Jobs.
- **Readback** — Independently match the original attempt to the named
  object's UID and resourceVersion. Storage attests to the version,
  released keys and authorized consumer grants on that object. The
  pinned reporting init verifies the exact policy bytes at first use.
- **Recovery and hold** — Storage resolves the credential and attempt with
  Operations. Control Plane verifies the reporting consumer's requirements
  and first-use result. Hold runtime Jobs for unresolved shared consumers,
  unproved grants or missing, mismatched or foreign evidence.

### 4. Immutable preparation ConfigMap create or reuse

- **Decision** — Hold pending Storage and Operations decision.
- **Authority and scope** — One target-authorized Deploy preparation writer
  would create the retained immutable
  `perf-platform/perfeng-checkout-439-preparation-v1` ConfigMap. Reader
  verification of an already matching object takes zero writes.
- **Prerequisites and attempt** — Verify the retained #21 member, approved
  target and preparation stage. Bind member digest, exact approved request
  digest and attempt before creating from authoritative absence. Bind
  reuse to the observed object's identity and verified retained content.
- **Readback** — Independently compare name, namespace, UID, ownership
  metadata, annotations, immutable setting and exact data, including
  absence of extra keys. After a lost create response, verify the original
  attempt linkage before treating the object as its accepted write.
- **Recovery and hold** — Deploy verifies retained identity and Operations
  owns target-side resolution. Foreign ownership, a collision, mismatched
  data or unresolved acceptance holds Job submission. A supported reuse
  decision preserves the existing object and its prior ownership.

### 5. Bucket Job API submission

- **Decision** — Hold pending Storage and Operations decision.
- **Authority and scope** — The target-authorized Deploy preparation writer
  would submit one native `batch/v1` Job to `perf-platform` for the
  retained bucket member, with an approved attempt-bound name derived
  from `perfeng-checkout-439-bucket-`.
- **Prerequisites and attempt** — Verify readiness, entries 2 and 4, and
  the #21 approval for the target, stage, attempt, member digest, pinned
  image and exact outgoing request bytes. Persist the authorized request
  identity before sending.
- **Readback** — Retrieve the attempt-bound Job independently and verify
  the original Job UID, annotations, owner and declared Job/Pod fields
  under #21's allowed defaulting rules. Record Kubernetes API acceptance.
  Verify the S3 outcome separately under entry 6.
- **Recovery and hold** — Deploy and Operations resolve API acceptance.
  Keep a missing, replaced, foreign or mismatched Job held. The original
  workload may already have reached Storage, so require entry 6's
  independent resolution before considering a new attempt.
  [Native preparation handoff][job]

### 6. S3 bucket creation by that Job

- **Decision** — Hold pending Storage and Operations decision.
- **Authority and scope** — The approved Job's pinned AWS CLI uses the
  separate Storage-issued bootstrap principal for `HeadBucket` and
  `CreateBucket` on `perfeng-artifacts` at the registered S3 service.
- **Prerequisites and attempt** — Bind the original Job UID and owned Pod
  identity, service identity, bucket, bootstrap grant version, and
  authorized Job attempt. The retained script creates only after definite
  absence and then checks bucket existence. An already authorized bucket
  can satisfy readiness after independent ownership verification.
- **Readback** — Independently observe the registered service and the
  expected bucket and ownership under an authorized observer. Use retained
  service-side attempt evidence to resolve the creating principal and
  accepted effect. Record bucket ownership and which attempt created it
  before completing recovery of an uncertain external write.
- **Recovery and hold** — Storage resolves uncertain service effects with
  Deploy correlating Job and Pod evidence. Hold on ambiguous absence,
  foreign ownership, unproved service identity, missing attempt evidence
  or potentially in-flight requests. Keep the Job and service request
  counts separate and require resolution before a replacement Job.

### 7. Conditional baseline policy object create

- **Decision** — Hold pending Storage and Operations decision.
- **Authority and scope** — A separate Storage-approved publisher would
  send one `PutObject` with `If-None-Match: *` for
  `perfeng-artifacts/policies/checkout-api/1.0.0/performance-policy.json`
  through the #84 path. Storage records the effective grant and its
  enforcement at the approved service, with replacement and deletion held.
- **Prerequisites and attempt** — Verify ready Storage and authoritative
  key absence under independent authority. Bind the authenticated release,
  the exact selected policy bytes and digest, preparation evidence,
  Storage approval, registered endpoint and CA, bucket, key, publisher
  grant version and original attempt. The release selects the policy
  bytes and destination.
- **Readback** — From a fresh process with a distinct reader, perform
  GET-only recovery. For the pinned checkout require the full range
  `bytes 0-497/498`, 498 exact bytes and the release-selected digest.
  Matching content establishes the required object state. Establish
  original publisher identity separately by an authenticated service
  receipt or independently retained audit evidence linked to the attempt.
  Existing identical content is reusable solely with the evidence
  required by #84.
- **Recovery and hold** — Storage owns resolution and Deploy preserves
  the original attempt and receipt. A lost response or concurrent
  conditional conflict permits readback. Hold further PUTs pending owner
  resolution of missing, conflicting, foreign or unreadable state or
  insufficient ownership evidence. Before the #70 checkpoint, independently
  prove the reporting init's exact-byte read. Pair the same principal's
  authorization denial on a write that could otherwise succeed with an
  authorized positive control. After the denial, independently read back
  the policy and verify unchanged size, digest and exact bytes. Record the
  release, target, policy identity and checkpoint without credentials.
  [Conditional publication contract][policy] · [Disposable evidence][policy-evidence]

## Owner sign-off and disposable qualification

Record both decisions on the exact reviewed revision and link their
authenticated approval artifacts. Approved effects must name the actual
execution identity, resource scope, attempt binding, independent observer
and recovery owner. Record any revised scope or hold with a reason and
its next required evidence. Bind the separately approved execution plan
to the same decisions and package version.

| Owner | Required record | Status |
| --- | --- | --- |
| Storage | Authorized signer, date, exact record revision, per-effect dispositions, selected E3 issuer and version, effective consumer grants, independent evidence owners and approval reference | Pending |
| Operations | Authorized signer, date, same record revision and per-effect dispositions, registered target, Storage signer, age recipients, distribution and API trust, exact principals and mutation scopes, maintenance window, and recovery authorization reference | Pending |

For [#131][admission-case] under [#25][admission], nominate the foundation
Secret CREATE in entry 1 on a separately registered disposable Kubernetes
v1.35.0 target with synthetic material. The proposed synthetic actor is
`system:serviceaccount:perf-platform:perfeng-e3-secret-writer`, scoped to
namespace `perf-platform` and Secret `perfeng-s3-server-auth-v3`. This tuple
is for the disposable qualification only. Storage and Operations must
confirm the selection, and Operations records the disposable target UID,
exact grant and admission scope, and distinct observer and control
principals before execution.

Under #131, Infrastructure verifies the allowed create and denial of a
wrong actor or name before persistence. From a fresh session, recover the
original UID and resourceVersion with zero replayed creates. Exercise a
paused former writer after handover. Record its Kubernetes API denial and
the drain or reconciliation of accepted in-flight work. Record a hold
where authority or safe recovery remains unproved. Attach the sanitized
results and Infrastructure and Operations dispositions to #25. Carry any
unresolved invariant or scope into #18.

## Evidence and handoff

The [#8 rehearsal][rehearsal] used synthetic grants and exercised the
pinned server, native bucket script, #84 publisher, and restricted
reporting consumer. GET-only recovery verified the baseline after the
successful PUT response was dropped. The restricted reporting grant
was denied a write to the vacant policy key and retained its required
`runs/` write. ADR 0005 records **37.63 seconds** for the paired
retired/current reader observations in its local replacement run.
The enrolled 15-minute revocation qualification measures from authorized
revocation on the same Service and policy object, with downtime measured
separately. The local run used file and service-discovery substitutes.
Enrolled SOPS/age delivery and source denial, destination Secret-write
recovery, independent emergency revocation, and cutover remain open.
[ADR 0005 rehearsal evidence][evidence]

[#18][writer] takes the dispositions and keeps all seven effects held
while decisions or evidence are pending. [#19][implementation] implements
only the effects that survive the signed scope and approved writer ADR.
It uses one shared fault matrix. #21 owns the native submission contract
and #84 owns conditional publication and recovery. Each must preserve
the independent readback boundary of the effect it hands off.

Enrolled execution remains held pending authenticated release, target
and authority binding, the independent #13 guard, #18/#19 writer
qualification, #20 stage evidence, #83 guarded sync, #21 preparation,
and the exact-pin Storage advisory gate in ADR 0005. Keep enrolled target
changes, immutable replacement, rotation, revocation, rollback and
retirement on hold pending their own authorization and evidence.
[T2 qualification][t2] · [SeaweedFS advisory][advisory]

[issue]: https://github.com/stanimirivanov/perfeng-deploy/issues/130
[e3]: 0005-storage-credential-delivery.md
[procedure]: ../installer-procedure.md#storage-credential-delivery
[handoff]: ../../README.md#publish-and-verify-a-retained-candidate
[delivery-policy]: ../../release/delivery.json
[stage]: ../installer-procedure.md#verify-the-inputs-for-one-checkout-stage
[writer]: https://github.com/stanimirivanov/perfeng-deploy/issues/18
[implementation]: https://github.com/stanimirivanov/perfeng-deploy/issues/19
[job]: https://github.com/stanimirivanov/perfeng-deploy/issues/21
[admission]: https://github.com/stanimirivanov/perfeng-deploy/issues/25
[admission-case]: https://github.com/stanimirivanov/perfeng-deploy/issues/131
[policy]: https://github.com/stanimirivanov/perfeng-deploy/issues/84
[policy-evidence]: https://github.com/stanimirivanov/perfeng-deploy/pull/128
[rehearsal]: https://github.com/stanimirivanov/perfeng-deploy/pull/129
[evidence]: 0005-storage-credential-delivery.md#disposable-evidence
[t2]: https://github.com/stanimirivanov/perfeng-deploy/issues/8
[advisory]: https://github.com/seaweedfs/seaweedfs/security/advisories/GHSA-8rrx-349w-6396

The [disposable first-create procedure](../installer-procedure.md#deliver-and-recover-the-first-seaweedfs-server-secret-on-the-disposable-target)
qualifies entry 1's one-send and independent recovery proposal under #19.
The enrolled-target disposition for entry 1 remains **Hold**. The qualification
does not authorize the other six effects.
