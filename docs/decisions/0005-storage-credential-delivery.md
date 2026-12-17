# ADR 0005 — Qualify operator delivery of the Storage credential package

Proposed on 2026-12-12. [T2 #8](https://github.com/stanimirivanov/perfeng-deploy/issues/8) stays open. Storage and Operations approve the production mechanism together after qualification. The [#130 decision record](e3-first-write-mutation-set.md) records the first-write scope awaiting their decision.

## Server selection for #130 · 2026-12-17

Reject 4.45 for new releases. Deploy selects
`chrislusf/seaweedfs:4.58@sha256:f26673b1a6c7545d8b68f70513ebe07b71d2c5d1173357039e5b679bcb5ea168`
in [selection.json](../../release/selection.json). The checkout root patches
the SeaweedFS Application's Helm image value. Publication checks the rendered
StatefulSet against that digest. The chart default remains unsuitable when
used independently. A new approved release is required for an enrolled upgrade.

[GHSA-8rrx-349w-6396](https://github.com/seaweedfs/seaweedfs/security/advisories/GHSA-8rrx-349w-6396)
lists affected versions through 4.47 and leaves the patched version blank.
The selection relies on [upstream fix 11494](https://github.com/seaweedfs/seaweedfs/pull/11494)
which keeps bucket operations outside object-prefix authorization, with
upstream regression tests. Its merge commit is the merge base of the
[comparison to 4.58](https://github.com/seaweedfs/seaweedfs/compare/f9289f057030f6cd1aa54c50273a3e3428f96f21...de24ffb097c85e6db7facb198439db38c8952b3a).
This revision also contains [dedicated bucket permissions](https://github.com/seaweedfs/seaweedfs/pull/12433)
and [lifecycle controls](https://github.com/seaweedfs/seaweedfs/pull/12327).
The pulled Linux amd64 manifest
`sha256:90b3ee2584264687a732c283a2cb553c41008d2b2af11ce4dc7a413beb70f2c7`
reported OCI revision `de24ffb097c85e6db7facb198439db38c8952b3a` and
`weed version` reported 4.58 de24ffb09.

This addresses server selection for isolated qualification. Local S3 controls
measure consumer compatibility. They do not independently certify the advisory
or qualify other platforms. Storage must independently review the exact pin
and proposed grants before enrolled use. Keep the seven [#130 effects](e3-first-write-mutation-set.md)
held for Storage and Operations. Reject rollback to the affected image.

## Historical signed-package rehearsal · 2026-12-17

**Retain SOPS/age as the leading candidate. No production path qualifies.**
The upstream advisory still reports affected versions through 4.47 and no
patched version on December 17. The earlier 4.45 pin remains held. Changing
the delivery service cannot establish bucket isolation. Storage needs a
reviewed remediation or replacement before accepting this server.

The [isolated test](../../tests/test_storage_credentials.py) ran with synthetic
keys, network-isolated Docker and the retained release from Deploy `05acf45`
(`sha256:356e0526d905e6ca66da7c58fddad95c3c7e357c0a21487d831f13e6319b066d`).
The policy writer used the separate synthetic #84 descriptor
`sha256:333b22ad9b56022d94f2bdb2dc533a40f424468081f794a28f8a2855fff61a19`.
The four consumer paths and the additional runtime stand-in below ran.
The original bucket script succeeded, the writer lost the conditional write
reply, and reporting read all 498 bytes. A reader write to the vacant key
returned AccessDenied. The observer checked absence before publication and
unchanged bytes after the replacement controls.

The test issuer signs a short-lived JWT over the exact encrypted package
digest, destination, synthetic target, version, descriptor and age recipients.
The recipient checks the signature and expiry before passing those same
bytes to SOPS, then checks the decrypted scope. The one-hour fixture lifetime
sets no operational policy. The signing key was discarded after issuance.
The old age recipient could not decrypt v2. The successor could. With the
primary directory and both operator identities unavailable, the recovery
identity restored the backup on the same host. Re-encrypting identical data
without a new signature failed. The recording destination observed one first
create and zero replays after reply loss. This models neither API admission
nor cross-host recovery.

| Final isolated pass | Seconds |
| --- | ---: |
| Prepare and sign both packages | 0.125 |
| Initial delivery / observation retry / backup restore | 0.017 / 0.016 / 0.014 |
| Shutdown to TCP / first exact read | 30.22 / 33.31 |
| Shutdown to retired reader denial and current exact read | 36.75 |
| Full test invocation including prior release | 118.66 |

The prior `0b8e407` release identified below matched the Storage contracts
and six pinned consumer members. Its server ran on the retained volume using
v2. Its bucket script succeeded with the existing bucket and the reporting
stage read the exact policy while v1 remained denied. A changed namespace,
key set or omitted row stopped the compatibility check. This proves credential
compatibility only. Keep the current grants during rollback and preserve
the inputs of running Jobs until Storage verifies drain and approves removal.

No operator prompts were required during the automated run. Human setup,
source ACLs, independent custody, declaration pruning, an enrolled Service
and elapsed time from authorization remain unqualified. The 900-second
live clock cannot start at shutdown. Keep #8 and NEW-01 open. Obtain per-effect
decisions under #18 before the installed #19 and #170 work. Reproduce via
the [storage procedure](../installer-procedure.md#storage-credential-delivery).

## Recommendation for #8 · 2026-12-16

**Qualify versioned SOPS/age delivery next. Keep deployment held.** One operator
can retrieve a private encrypted artifact and use the same destination writer
without operating a dedicated SFTP endpoint. Storage must authenticate the
approved version, target, descriptor, scope and recipients independently of
decryption. Reject stale or substituted packages. Operations must qualify
private distribution, separate recovery custody, recipient rotation and
restoration without the normal source. Removing a recipient cannot revoke
copies already decrypted. Only the serving system can reject retired keys.
Keep all populated data outside Git, the release and Argo.

Prefer SFTP if an enrolled service already provides cheaper measured recovery,
central read revocation or required access logs, or if protected recipient
custody cannot be sustained. Neither path passes until the server hold below
is resolved. No approved store or bootstrap authority exists for ESO.

### Original E3 proposal

Rehearse [candidate E3](../../tasks/plan-2026-12-09.md#baseline-writer-and-candidate-technologies-d1d3-e1e3). Storage prepares a target-specific versioned package with matching server and client material, grants each consumer its own scope, and publishes it to a private, access-controlled SFTP location. Operations approves the endpoint and its host identity, the scoped operator, the target-specific writer and maintenance window, and the independent revocation access. One authorized operator retrieves the package and uses the approved writer after namespace enrollment. Kubernetes stores the material next to its consumers. Deploy publishes the requirements and verifies their per-object evidence before each use. The release descriptor carries the names, keys, owners and deadlines from [ADR 0002](0002-release-delivery-rules.md). It carries neither the package nor its private values. Exclude the `perfeng-demo-readonly` OCI profile.

The package's public record identifies its issuer, opaque version, target, authorized consumer scope and the requirement identities. The authorized writer validates the private key set and matching grants before the first submission. The owner attests the exact target, release, requirement, object UID and resourceVersion after the write. A metadata read establishes object identity and presence. Recovery also needs the independent owner evidence for the values and the original attempt binding. Keep private bytes and write proofs under the approved custody. [Destination rules](0002-release-delivery-rules.md#production-installation-and-rehearsal) · [Stage verifier](../installer-procedure.md#verify-the-inputs-for-one-checkout-stage)

## Pinned consumers

| Consumer and first use | Supported flow and material | Proposed authority and scope |
| --- | --- | --- |
| SeaweedFS 4.58 via Deploy over Environment `490b650`, before foundation sync | Combined server startup requires `/run/s3-auth/s3.json` from `perf-platform/perfeng-s3-server-auth-v3` and starts with `-s3.iam=false` and no mounted workload token. HAProxy forwards the Service's TCP traffic to loopback S3 port 9000. | Storage produces the server's match table and policies. Give access to the config to the SeaweedFS container and approved writer only. |
| Retained native bucket Job in `perf-platform`, after foundation readiness | The pinned AWS CLI 2.36.37 signs from `perfeng-s3-auth` keys `access-key` and `secret-key`. The original `bucket.sh` checks `HeadBucket`, creates `perfeng-artifacts` only on a definite absence, then checks `HeadBucket` again. The Job disables token automount. | Storage issues a separate bootstrap pair for bucket existence and creation on the selected bucket. Operations approves the native Job submission separately from the grant. |
| Deploy #84 publisher, before the baseline preparation checkpoint | The checkout-only route reads a static SigV4 pair from a private file, and sends a conditional `PutObject` to the exact selected policy key. Recovery uses an independent ranged read. The installed command holds. The current handoff contains no dedicated publisher credential row. | Storage issues a separate writer grant for the exact policy object. The publishing operation and private input format need an approved enrolled path under #84. No workload Secret name or permanent shared writer is allocated here. |
| Reporting `stage-inputs` in Packaging `5a57925`, before runtime Jobs | The init copies objects with the pinned AWS CLI and checks lengths and digests. Both staging and the report uploader read `perf-generators/perfeng-s3-uploader-auth` keys `access-key` and `secret-key`. Neither input supplies a session token or an issuer exchange. | Storage issues a separate reporting principal. Grant policy reads only at the policy prefix, plus the required reads and scoped writes under `runs/`. The retained Secret also serves other runtime templates. Check their grants and running Jobs before rotation or retirement. |
| Control Plane before workload sync | [Control Plane at 1d031b2](https://github.com/stanimirivanov/perfeng-control-plane/blob/1d031b227fd3828f910406e42e50c7986a0023b5/internal/app/storage.go#L41) uses the AWS SDK default chain. Its Deployment imports the whole `perf-platform/perfeng-control-plane-runtime` Secret. | Give a distinct reader required Run object reads only. Database and Storage must verify `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` alongside the preserved database URL. The explicit key contract only names `PERFENG_DATABASE_URL`. Resolve this gap before integrated delivery. |

[Pinned server spec](https://github.com/stanimirivanov/perfeng-environment/blob/490b650dc8ea9a53fe98003693bab502ad021539/charts/seaweedfs/templates/statefulset.yaml#L48-L62) · [Pinned native source](https://github.com/stanimirivanov/perfeng-deploy/blob/9a963a9328104a0b8695d04fa0cbe56d2fd583f3/release/preparation/bucket.yaml) · [Publisher](../../tools/policy_publication_lab.py) · [Pinned reporting Job](https://github.com/stanimirivanov/perfeng-k8s/blob/5a57925f573977500c7ff9c21c51f921efdf325d/packages/runtime-inputs/local-kind-checkout-1.1.1/files/jobs/reporting.yaml)

## Alternatives evaluated

- **Short-lived workload identity.** The pinned server starts from static file configuration with IAM disabled and has no projected workload token. The pinned bucket and reporting clients receive static pairs through `secretKeyRef`, and the #84 writer uses a private static pair. Keycloak starts after foundation sync and its database preparation, so it cannot issue foundation credentials at first use. AWS CLI or upstream SeaweedFS identity features alone leave these exact consumers unchanged. Reconsider with a reviewed server and chart, workload-token exchange at the bootstrap, publisher and reporting callers, and an independently available issuer with qualified trust and revocation. Identity must approve the issuer dependency. [Pinned installation order](https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/named-checkout-preview.md#L179-L187)
- **External Secrets Operator with Vault KV v2.** A namespaced `SecretStore` using a dedicated Kubernetes ServiceAccount could deliver the same static inputs. Infrastructure would have to qualify and operate the pinned controller, CRDs, namespace RBAC, Vault authentication and CA before foundations. Operations would authorize the endpoint and a role bound to that namespace and ServiceAccount. Storage would grant read access to precisely the target and approved package paths or versions, and Deploy would publish the store and destination declarations. It needs a first-use source-scope denial test that proves the destination Secret remains unchanged, plus a retention test for pruning and provider failure. ESO cannot withdraw static S3 material from an already running SeaweedFS process. It also cannot update data in the selected immutable server Secret. The selected release has no approved backend, store bootstrap or controller receipts. Reserve this path for a concrete delivery limitation that justifies operating the extra services. [Vault provider](https://external-secrets.io/latest/provider/hashicorp-vault/) · [ESO lifecycle](https://external-secrets.io/latest/guides/ownership-deletion-policy/)
- **SOPS and age.** The release's current encrypted handoff protects other retained release evidence. Using this substrate for Storage would need destination custody and recovery for the decryption recipient, a scoped package source, and the same approved write path and independent service revocation. Keep populated values out of the signed release graph and avoid adding a separate runtime decryption service for this candidate. [Release delivery rules](0002-release-delivery-rules.md)
- **E3 operator delivery.** This uses one approved transfer and one destination writer with separate grants. Its control plane requires the SFTP service, bootstrap server trust and operator authentication, plus the approved Kubernetes writer and recovery authority. Every destination mutation needs independent readback and authority. Emergency revocation needs an independent route when normal delivery is unavailable. Qualification must show that operational burden with one operator, including the cold resume and emergency cutover. [T2 gates](https://github.com/stanimirivanov/perfeng-deploy/issues/8)

## Fixed-descriptor rotation and safety gates

The generated handoff calls for an immutable server Secret with a fixed referenced name. Kubernetes prevents changes to its data. A versioned replacement **name** changes the workload reference, which changes the bound payload and release descriptor. Reusing the name by deleting and recreating the Secret could leave a mounted old object, change the UID and create a restart or rollback gap. This ADR does not approve that operation. Storage and Operations need an approved fixed-descriptor rollout or delivery contract before any enrolled rotation. Bootstrap and reporting consume environment variables and require a new process to acquire new values. The testable acceptance is an authorization rejection for the retired reader and an exact-byte read by the replacement on the same Service and object no later than 15 minutes after the authorized revocation, with service downtime measured separately. Independently prove denial to a paused superseded writer and drain or resolve accepted writes.

The upstream advisory [GHSA-8rrx-349w-6396](https://github.com/seaweedfs/seaweedfs/security/advisories/GHSA-8rrx-349w-6396) lists the former SeaweedFS pin under affected versions `<= 4.47`. Its structured record listed no patched version when rechecked on 2026-12-16 for `chrislusf/seaweedfs:4.45@sha256:fc9f76fa993ad69966ffeb2f65d0318fcae39c6f8e20cf68ef7b3a5cb97769e5`. Treat bucket isolation for object-scoped writers as unproven even on a later tag. An ordinary object authorization control cannot qualify this advisory. Storage needs an independently reviewed affected-surface assessment and a qualified remediation or replacement on the exact production pin before authorizing the deployed grant.

## Recovery, rollback and retirement

The [installer procedure](../installer-procedure.md#storage-credential-delivery) sets the prerequisites and stop points. A lost acknowledgement permits observation of the original attempt and exact object under independent authority. Ambiguous effects require the Storage or Operations owner to resolve them before any next write. #18 owns the approved writer protocol and #19 owns its adapter implementation. #20 owns all-row and stage evidence, #83 owns the guarded root sync and #21 owns the native bucket submission. Authenticate the release through #12 and link the independent #13 create and sync guard qualification. Bind their passing evidence to the current target and descriptor before approving a write.

Rollback must first prove the previous supported release can consume the currently authorized object layout. Hold before mutation if a required name, key, format or grant differs. Verify that pruning a declaration retains an object referenced from a running Job or supported release. Storage confirms authorization, in-flight work and downstream use. Deploy verifies references and required release compatibility. Operations approves cleanup and any transfer from the legacy Environment writer after the integrated evidence. Emergency revocation overrides retention of access. Retained credentials remain in approved custody until retirement. No production path is qualified by this ADR. [Integrated acceptance #70](https://github.com/stanimirivanov/perfeng-deploy/issues/70)

## Disposable evidence

The [comparison](../../tests/storage/delivery.py) used Deploy `0b8e407`
descriptor `sha256:5df5d5fab19deec83c7f9172d930f1720979e6f76d55961fa6437ddf2212c272`,
Packaging 1.1.1 and the same synthetic #84 policy described below. Each path
delivered the same matched inputs to one recording writer scoped to a single
server mount. The fixture supplied approved bytes and derived client pairs.
It modeled UID readback and immutable replacement in memory. It did not issue
Kubernetes writes, verify signed owner evidence or exercise #19.

| One automated pass, seconds | SFTP | SOPS/age |
| --- | ---: | ---: |
| Prepare both versions and recovery copy | 0.021 | 0.079 |
| First delivery | 0.268 | 0.010 |
| Denial and unavailable source | 0.766 | 0.042 |
| Retry and observe original UID | 0.263 | 0.011 |
| Restore v2 from separate custody | 0.003 | 0.011 |
| Shutdown to TCP listen | 25.52 | 27.59 |
| Shutdown to first verified read (outage upper bound) | 27.67 | 31.54 |
| Shutdown to both retired denial and exact current read | 29.47 | 33.42 |
| Total pytest elapsed | 65.66 | 66.76 |

SFTP needed host trust, operator SSH key, read-only account, file permissions
and an age recovery copy. It denied a foreign key and an out-of-scope file.
SOPS used two age recipients and a backup ciphertext. A foreign key and the
operator on another package could not decrypt. This checks recipient scope,
not a repository ACL. Both lost access to the primary file without changing
the destination. Each retried retrieval once after a discarded acknowledgement,
with one original create. Removing the primary directory and operator key
forced recovery through the alternate key on the same host. Both versions
were staged before restart. No operator prompts occurred. Human setup,
hands-on time and independent machine loss remain unmeasured.

Both paths ran the bucket, conditional publication, dropped reply, independent
unchanged readback and reporting controls below. A separate SigV4 client
stood in for the runtime SDK, read a known Run object and was denied a write
to a vacant Run key with independent absence checks. The retained data survived
restart. The old client failed before switching to current credentials.
TCP readiness alone did not establish S3 availability. These local paired
times fall within 900 seconds but do not establish live revocation timing.

### Required writer scope and retirement

Keep [the seven first effects](e3-first-write-mutation-set.md) held. Create
the server, bootstrap and reporting Secrets, create or reuse the immutable
preparation ConfigMap, submit the retained Job, create the absent bucket and
conditionally create the policy. Deliver the publisher pair privately.
Separately authorize creation or coordinated whole-object replacement of the
runtime Secret with Database. For rotation, approve drain and stop, retain the
volume, require old UID preconditions for fixed-name deletion and recreation,
observe new UIDs, restart the server, replace affected clients and restart
consumers. Withdraw temporary grants and verify old and new access. An
interruption requires observation before another write. No such grant follows
from this comparison.

After #8 selects a source, preserve this revision, measurements and reproduction
instructions. Retire only the losing transport adapter after retaining its
unique denial and recovery regressions. Keep shared writer, access, interruption
and byte comparisons.

### Earlier four-consumer control · 2026-12-12

The test uses the [retained #84 publication](https://github.com/stanimirivanov/perfeng-deploy/pull/128) descriptor `sha256:3ce35d22f7597d9ec41dfebd6fd89ba4b41afc7ba51e1d26ff8a0d7d13258b62` for the pinned StatefulSet, HAProxy ConfigMap, preparation ConfigMap and native bucket Job. The separately generated test OCI descriptor `sha256:333b22ad9b56022d94f2bdb2dc533a40f424468081f794a28f8a2855fff61a19` binds the packaged baseline bytes. The separate #84 fixture approval references that digest and binds it to the retained synthetic registration, target UID, endpoint and CA. The local observation target is `perfeng-disposable-policy`, with SeaweedFS 4.45, HAProxy 3.2.23 and AWS CLI 2.36.37 in an isolated Docker network namespace. A read-only local file substitutes for the immutable Secret. A host alias substitutes for Service discovery. The native bucket and reporting clients run in the namespace through the pinned proxy. The #84 publisher uses its existing loopback TLS bridge and a private Unix socket.

| Observation | Result and extent |
| --- | --- |
| Four consumer paths | The pinned SeaweedFS TCP listen probe passed. The scoped bootstrap principal first observed `HeadBucket` 404 and the original bucket script created and rechecked the bucket. The #84 lab observed `GET` 404, one accepted conditional `PUT` 200 with its reply discarded, then one `GET` 206 from a fresh process without a writer profile. A reporting write to the vacant policy key and an out-of-scope writer request returned `AccessDenied`. An independent read confirmed each key remained absent. The reporting init staged 498 exact bytes with SHA-256 `e64925fbc0c95880be672687c123a182917d129bc472edff07cac3e1f699abf1`. The same reporting grant retained its required `runs/` write. |
| Replacement fixture | The initial server config uses version `v1` for the reader and publisher and distinct synthetic bootstrap and observation scopes. The `v2` server starts on the retained data directory with replacement reader and publisher pairs. The paired current exact-byte read and retired `InvalidAccessKeyId` were observed **37.63 seconds** from before local shutdown, including proxy restart and probe time. Requests under the retired writer also returned `InvalidAccessKeyId` on the vacant rotation control. The v2 writer created that control with a conditional PUT and an independent exact-byte read confirmed its effect. The v2 reader received `AccessDenied` on an unconditional PUT to the original policy, an independent GET matched the original bytes, and the original reporting init staged the policy again. This local interval is distinct from measured Kubernetes Service downtime and the authorized 15-minute target revocation clock. The fixture did not hold or drain a running publisher. |
| Delivery and recovery still due | SFTP enrollment and source denial, destination Secret provisioning with lost acknowledgement, #19 foreign-state refusal, protected target sync and Job submission, independent emergency revocation during a delivery outage, prior-release compatibility, pruning and retirement all require approved target execution. The lost acknowledgement above concerns policy object creation. The replacement publisher control uses a synthetic key and the native CLI because #84's checkout-only sender binds its credential pair to the lab. |

[Reproduction command](../installer-procedure.md#exercise-the-pinned-consumers-locally) · [Test](../../tests/test_storage_credentials.py)
