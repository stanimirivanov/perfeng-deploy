# Installer release procedure

## Independent checkout preflight

Use the [installed runbook](installer-runbook.md#setup--prepare-the-installer-on-linux-amd64)
for cold setup, public acquisition, pre-reservation preflight and the separate
private reader, cold-worker and enrolled access checks.

### Infrastructure preflight handoff

For #167, Infrastructure supplies the following in one Operations-approved
session. Deploy does not reserve a cluster, grant permissions, create a Pod,
write a Secret or issue evidence. Do not treat a recorded transport as live
qualification.

1. Before reservation supply a dedicated GHCR reader for
   `stanimirivanov/perfeng-control-plane` with package Read and only
   `read:packages`. Place a private regular JSON file at
   `enrollment/control-plane-image-reader`, owned by the operator with
   mode 0600, at most 8192 bytes, containing only `username` and `token`.
   No shell export, Docker config or public checkout credentials are used.
   The reader phase challenges GHCR, requests only repository pull scope
   and verifies the returned manifest or index by digest (4 MiB limit).
   The retained migration and server must agree. Require this result and
   the separate host check on the approved descriptor before reservation.
2. Enroll the API and CA in `enrollment/first-create/<targetUid>.cluster.json`
   alongside the audited registration `<targetUid>.json`. Supply the observer
   kubeconfig through `workloads/registration.json`. The stage observer
   needs named get for kube-system, the selected Node and every due Secret
   and ConfigMap. Preserve the workload writer's named kube-system read
   and named get and patch for selected workload Applications. Never
   substitute a general administrator. Follow the
   [enrolled access check](installer-runbook.md#access--recheck-scoped-access-after-enrollment)
   for both identities. Review the effective bindings, including grants by
   name on later Secrets and non-workload Applications. Resolve an unexpected
   or inconclusive answer before sync. Infrastructure still reviews all RBAC.
3. Before the first consuming Job, register one fresh worker by Node
   `name` and `uid` in `enrollment/first-create/<targetUid>.worker.json`.
   Independently verify the selected image was absent, no preload or
   ambient credential provided access, and a new pull completed on that
   worker with only `perf-platform/perfeng-control-plane-registry`.
   Compare the resolved platform manifest to the selected index if needed.
   Preserve provider evidence of cache state, worker, pull outcome and
   the exact Secret UID and resourceVersion before and after the pull.
   Never issue a live assertion for an existing cached image, a different
   credential, a changed object or a simulated transport.
4. Use the existing stage-owner ES256 profile and Operations-enrolled
   `enrollment/stage-owner-jwks.json` for the Infrastructure issuer.
   Supply `enrollment/cold-worker.jwt` with the usual audience, type,
   issued-at and expiry. The issuer names the pair of target UID and
   `Infrastructure`. The subject names the following scope with the same
   canonical JSON and RFC 6920 digest convention as stage verification.

| Scope field | Required observation |
| --- | --- |
| descriptor | Approved descriptor digest |
| targetUid, workerUid | Observed kube-system and Node UIDs |
| image | Full retained Control Plane reference including digest |
| namespace, secret | perf-platform, perfeng-control-plane-registry |
| object | Metadata-only uid and resourceVersion strings |
| cache, result, source | absent, pulled, live-worker |

The operator needs the pinned kubectl and curl for the metadata-only check.
Restore stale enrollment or repeat authorized provider qualification before
retry. Do not issue a replacement assertion from a laptop manifest read.
A passing preflight never replaces the guarded dispatch verdict.

For a published OCI release, select one descriptor digest and use the Operations enrollment on the installer laptop. The acquisition procedure dispatches the approved references, retains the encrypted result and independently verifies its release content, provenance and approval. Repeat offline verification for each current or rollback release before using its members. Private hosted qualification is tracked in Infrastructure #226. [Acquire one approved release](encrypted-acquisition.md)

Before Operations signs or commits a new approval, run the maintained
`prepare-approval` step on the enrolled laptop. It verifies both retained
copies with pinned Cosign in the already-present digest-selected image. If
trust, local permissions or isolation fail, restore the named prerequisite
and repeat from a fresh shell. A matching existing approval retains its
original time. This preparation step never contacts the target. Target
preview is a separate, explicitly selected command.
[Operations approval procedure](operations-approval.md#verify-both-copies-before-signing)

## Obtain unsigned checkout digests for disclosure review

Operations can run **Publish release candidate** on protected `main` with **reproduce_only** checked. This job has read-only repository access. It resolves `qualification/checkout-packages.json` from the exact Deploy commit in the provenance materials, builds twice, compares the full layouts, and reports the workload, enrollment and installer references. Record the workflow run, commit and all three digest references with the disclosure review. A failed build or comparison leaves no eligible release. Signing, promotion and installer trust enrollment require their respective approvals. [Checkout disclosure rehearsal](../qualification/checkout-disclosure.md)

To inspect a local candidate during publication, verify its directory against the trusted candidate digest. This check reproduces the inventory. Operations approval and build provenance are verified by the published release procedure above.

```sh
python -m handoff verify "$RELEASE_DIRECTORY" "$DESCRIPTOR_DIGEST"
```

Record the descriptor digest alongside the target approval. For a current-format
rollback candidate, use the same Deploy command with that candidate's directory
and independently approved descriptor digest. The verifier requires the
runtime-template policy carried in that candidate. For a superseded bundle,
including an index that predates that policy, use the original verification
path in Perfeng Environment. Preserve the original release, locks, receipt and
journal bytes for historical verification and interrupted legacy resume.
[Deployment ownership and cutover](decisions/0001-deployment-ownership.md#cutover)

## Root activation and foundation sync

Select the completed Infrastructure registration for the target. The installer
reads its dedicated kubeconfig, context and recorded kube-system UID. Use the local OCI candidate and the digest from its publication
receipt. The preview verifies the full layout before the first Kubernetes GET.
It prints the desired root, observations of each root-managed object, and the
external AppProject UID and spec digest. CI reports the candidate digest;
retain the release through the approved private delivery route.

```sh
python -m handoff preview-root "$RELEASE_DIRECTORY" "$DESCRIPTOR_DIGEST" \
  --registration "$TARGET_REGISTRATION"
```

For the approved public checkout, pass the output directory from
`acquire-approved --anonymous` and the active checkout enrollment.

```sh
python -m handoff preview-root "$NEW_DIRECTORY" "$DESCRIPTOR_DIGEST" \
  --checkout-enrollment "$CHECKOUT_ENROLLMENT" --registration "$TARGET_REGISTRATION"
```

The installer replays retained approval membership under the current signed
policy and checks the receipt, public package graph and detached provenance
before reading the target. It rechecks approval before returning the diff.
An expired policy requires Operations renewal. If the selecting commit changes
and the retained membership no longer verifies, acquire a fresh verified directory.

A fresh invocation repeats the reads. `absent` means the named GET found no
object. `desired-fields-match` compares the selected fields only. An existing
object still needs independent ownership evidence. `differs` or an unreadable
object requires investigation before activation. Review the project policy
against the registration, including the root destination and required resource
kinds. The preview does not authorize creation, sync or adoption.

The following live sequence awaits fresh-target qualification under
[#13](https://github.com/stanimirivanov/perfeng-deploy/issues/13). Existing
installations stay with their approved writer through explicit cutover. At each
mutation approval, revalidate the release verification policy against trusted
UTC time and the target's minimum policy version. Require a signed policy
issued less than 24 hours ago that is still unexpired. Hold immediately on
known revocation. After expiry, resume only with fresh policy and applicable
approval.

1. Confirm the verified release and registered target against the approval,
   including the API/context, CA, cluster UID and enrolled controlling AppProject.
   Inspect the root and every existing namespace, workload AppProject and child
   Application in the release graph. Match identity, ownership and observed
   state to the approved graph and stage, including Application source,
   revision, destination and manual sync policy. Hold all writes for owner
   review on any mismatch, foreign, partial or ambiguous ownership, or uncertain
   prior effects.
   On the dedicated checkout path, use the [root-create procedure](#create-the-approved-checkout-root-with-sync-held).
   Operations authorizes the create against the current preview. Record the
   stored root UID and ownership evidence before requesting the next stage.
2. Obtain separate Operations approval to **sync the root**. Keep child
   Applications on manual hold. Immediately before sync, the protected route
   repeats the root and existing graph checks above and revalidates the target,
   release, verification policy and every due [#20](https://github.com/stanimirivanov/perfeng-deploy/issues/20)
   row using the [stage verifier](#verify-the-inputs-for-one-checkout-stage)
   for `root`. Use the [protected root sync procedure](#reconcile-the-approved-checkout-root)
   to sync only the approved root. After interruption, establish which resources reconciled and verify
   their ownership and expected state before resuming under applicable approval.
3. Observe the target after reconciliation. Match each expected namespace,
   workload AppProject and child Application to the verified graph, checking
   ownership, child sources and destinations. If anything is missing, foreign
   or ambiguous, hold foundation sync for resolution.
4. After the root has reconciled the namespaces, use the
   [stage verifier](#verify-the-inputs-for-one-checkout-stage) for `foundations`.
   Obtain separate foundation sync approval. Immediately before each sync,
   the protected route must repeat verification against current objects and
   evidence. Hold on any failed or uncertain check. Sync only the selected
   foundation Applications and confirm their expected state before preparation.

The payload index records each member’s stage, effective namespace and owner.
At the separately approved native preparation stage, use the installer-owned
members in index order: the preparation ConfigMap, followed by bucket,
database roles, Keycloak database, migration, schema qualification, runtime
grants and execution registry. The execution registry Job checks the selected public
k6 and analysis digests anonymously. The private Control Plane image still requires
its scoped pull Secret. Supply private values through the approved
target route. Deploy tracks live submission and recovery of interrupted
preparation writes in [#21](https://github.com/stanimirivanov/perfeng-deploy/issues/21).

### Rehearse the retained database-roles Job

On the disposable foundation target described below, set both `PERFENG_FOUNDATION_SYNC=1` and `PERFENG_DATABASE_ROLES=1` before running the storage-dispatch rehearsal. It stages synthetic preparation inputs before enrolling the SeaweedFS first-create policy. Once both foundations are Ready, the owners issue new evidence bound to the preparation stage. The rehearsal uses a fresh database and checks that both role names are absent.

The installed preview and recovery commands take the same approved directory, release digest, reader registration, enrollment, evidence directory and canonical attempt UUID:

```bash
roles=(python -m handoff database-roles "$NEW_DIRECTORY" "$DESCRIPTOR_DIGEST"
  --registration "$REGISTRATION" --checkout-enrollment "$CHECKOUT_ENROLLMENT"
  --evidence "$STAGE_EVIDENCE" --attempt "$ATTEMPT_UUID")
"${roles[@]}"
"${roles[@]}" --check-guards
"${roles[@]}" --recover-uid "$ORIGINAL_JOB_UID"
```

The preview returns the original member digest, exact outgoing Job and request digest, and the native policies and bindings for owner review. The rehearsal owner enrolls the claim and guards for that release, target, request and writer before granting the disposable writer authority. For enrolled disposable sessions use the [installed preparation steps](installer-runbook.md#preparation--prepare-roles-and-the-keycloak-database). The low-level preview still refuses direct submission. The qualification writer remains a separate fixture. It rechecks current preparation evidence and admission, seals the ConfigMap once, then sends the exact bytes once. Any uncertain acknowledgement requires read-only recovery.

For a registered disposable target, run the qualification writer command with `--check-only` before granting claim PATCH or Job CREATE. It checks the enrolled endpoint and CA, live cluster and writer identities, admission, current preparation evidence and the unspent claim. A successful check performs zero writes. Submission rechecks these inputs.

Recover the UID from the independent API server's successful Job CREATE audit response. Check that the request matches the preview, then supply that UID from a fresh directory. Recovery checks the fixed name, UID, binding annotations, defaulted Job spec and successful completion. The independent database client uses verified TLS and separate logins to confirm that both roles can connect and only the migration role has database CREATE. The rehearsal writes the non-secret result to `database-roles.json` in the lab directory. To continue on the same disposable target, also set `PERFENG_KEYCLOAK_DATABASE=1` before starting the rehearsal. Use `keycloak-database` in the preview and recovery commands above, with its own attempt UUID and original Job UID. It has a separate writer, sealed claim and admission policy. The observer first checks that the database and login are absent. After recovery a separate Pod queries the PostgreSQL catalog as the DBA and connects to `keycloak` as `perfeng_checkout_keycloak` using the provisioned password, SCRAM and hostname-verified TLS. Check the owner, role privileges, session identity and negotiated TLS version in `keycloak-database.json`. Checkout-13, migration submission and production remain gated.

### Preview and recover one retained migration Job

For an installed disposable session, follow the ledger step in the runbook.
Database supplies private `enrollment/migration-ledger.json` with `attempt`,
`writerUid`, `rows` and `jwt`. Derive every version and lowercase SHA-256
from the exact SQL blobs embedded by the selected Control Plane revision,
in filename order. Each row has only `version` (filename) and `sha256`.
Use the enrolled Database stage JWT profile over targetUid, descriptor,
image, sourceRevision, destination, attempt, writerUid and ledgerDigest
(the canonical digest of rows). The Database signature attests completeness.
The installer has no source checkout and cannot infer omitted files.

The installed preview and observation recover both prerequisite Jobs and
check the enrolled database first. The lower-level commands below are
qualification interfaces. Neither route permits migration submission or
a positive installed checkpoint pending #120 and #121.

For an independent Database review, run the checkout-only command
`python -m qualification.e3 migration-observation CAPTURE ENROLLMENT PREVIEW`
in private custody. Supply the Operations enrollment directory containing
`migration-destination.json`, `migration-ledger.json` and `stage-owner-jwks.json`.
Keep the complete private JSON output from the authenticated installed preview
as PREVIEW. This replaces the loose digest and destination file. The tool
rechecks the Database signature, destination, writer, scope and serialized
request digest. A self-consistent preview cannot establish release approval.
Obtain it directly from the reviewed session.

CAPTURE contains the enrolled destination, read-only PostgreSQL snapshots
(before and after with observedAt and xmax), commit status and full xid
(commit), and ordered rows with version, sha256, xmin and applied_at. Include
the observed Pod socket (connection with podUid, source and destination
addresses and ports, openedAt and closedAt) and native UTC PostgreSQL jsonlog
entries (logs) for the complete capture interval, including rotations. Keep
the original order, session_id and line_num. Do not select records by the
session ID in the signed observation. Preserve the original
timestamps and completed INSERT records, including distinct lines in the same
millisecond. On mismatch, hold and recover the original records. Never retry
the Job to replace missing evidence.

The producer checks both socket times, both snapshot times and every
`applied_at` before emitting a fragment. A nonzero fractional digit beyond
six places stops preparation, even if truncation would place the row inside
the socket interval. Preserve offsets and trailing zeros. If a time cannot
be represented exactly in microseconds, retain the original capture for
Database and Infrastructure review. Do not round it or sign a fragment.

Preserve `connection.podUid` exactly as recorded. The producer requires a
string of 1–128 lowercase ASCII letters, digits or hyphens. It checks the
format only. Before signing, compare the UID with the original Pod CREATE
response and mounted CA evidence. A well-formed UID can still identify a
different Pod.

Before emitting a fragment, the producer checks both snapshots against
enrollment. Each `databaseOid` must be a JSON integer. Each `serverAddress`
must be the canonical enrolled IP, either bare or with its full host prefix
(`/32` for IPv4 or `/128` for IPv6). Preserve the observed form. If either
check fails, recover the original records before signing.

Keep output private. It contains only the unsigned database portion of the
observation. Database must separately verify
the original Job and Pod audits, mounted CA, execution and socket evidence
before signing the complete version 2 observation. A captured file by itself
proves neither its origin nor the identity of the executing Pod.

Migration submission is held. The installed command refuses `--submit`
before sending any target request. Use preview and read-only recovery for
reviewed inputs and an independently observed original Job. Live migration,
checkout-13 and production remain gated.
[#21](https://github.com/stanimirivanov/perfeng-deploy/issues/21) · [#117](https://github.com/stanimirivanov/perfeng-deploy/issues/117)

1. Retain the output of the approved installer, the independent Operations
   enrollment, the Infrastructure registration and the owner evidence for
   `preparation`. Verify foundations and the existing owner-controlled
   prerequisites, including the preparation inputs, PostgreSQL TLS, migration
   role and the required Keycloak database. Use the same retained directory in
   each invocation. Install the locked publisher extra and use the pinned
   kubectl, curl and Cosign. The migration command takes no producer paths.
2. Use the registered reader with named reads of the existing
   `perf-platform/checkout-migration-creator` ServiceAccount, the migration
   Job, its ValidatingAdmissionPolicy and binding, the registered cluster UID
   and due stage metadata. Keep the Job, ServiceAccount and reviewed Deny
   binding in place for recovery. Operations supplies the original policy and
   binding readbacks from private custody as `{"items":[jobPolicy,jobBinding]}`.
   The command verifies both objects against the reviewed request and their
   recorded identities. Preview and recovery need no writer credential.

   The following temporary directory rules apply to the standalone
   `migration` command. The [installer book](installer-runbook.md) commands
   `preview-migration` and `observe-migration` reuse the verified observer
   in the approved session, independent of `TMPDIR`.

   Each standalone preview or recovery captures the registered context once. Kubectl
   embeds any referenced CA and client certificate and key in a private
   temporary kubeconfig. All target checks and reads in that invocation use
   this copy. Supply static reader credentials, such as an inline bearer token
   or a client certificate and key. The command refuses `tokenFile`, `exec`
   and `auth-provider` credentials before requesting the target.

   Keep the snapshot in an Operations-approved private temporary location.
   Set `TMPDIR` before invoking the command to select that directory. With
   `TMPDIR` unset, the command uses the default temporary directory. An empty
   `TMPDIR` or unavailable configured directory stops the command before
   target reads. The snapshot is owner-only and the command removes it when
   it exits normally. After a forced termination or reboot, confirm the
   invocation and its kubectl processes have stopped. Remove any abandoned
   `perfeng-migration-*` snapshots under the same credential custody.

   Coordinate endpoint, CA or credential changes with Infrastructure. Restart
   preview or read-only recovery with the current registration after a change,
   using the original retained evidence for any earlier attempt. The current
   invocation continues with its captured configuration or refuses if that
   configuration can no longer reach or authenticate to the registered target.
   [#118](https://github.com/stanimirivanov/perfeng-deploy/issues/118)
3. Before preview, Operations enrolls the destination and Job controller
   identity as described below. Before any separately authorized disposable
   run, the DBA retains a read-only pre-run snapshot. Infrastructure and the
   DBA must have the audit, mounted CA, connection and server log producers
   ready before the Job can start. The DBA also supplies
   the expected ledger from the selected immutable migration image. Prepare a
   JSON array with one object per migration in version order, using only
   `version` and `sha256`. Compute
   `LEDGER_DIGEST` as SHA-256 of that array encoded by the installer's retained V1
   JSON encoder, with the `sha256:` prefix. For example, with the DBA's
   `expected-ledger.json` on stdin:

   ```sh
   LEDGER_DIGEST=$(python -c 'import hashlib, json, sys; from handoff.canonical_json import encode; print("sha256:" + hashlib.sha256(encode(json.load(sys.stdin))).hexdigest())' < expected-ledger.json)
   ```

4. Preview in Bash using the selected `ATTEMPT` name and the observed
   `MIGRATION_WRITER_UID`. Retain the output in Operations custody.

   ```bash
   migration=(python -m handoff migration "$NEW_DIRECTORY" "$DESCRIPTOR_DIGEST"
     --registration "$REGISTRATION" --checkout-enrollment "$CHECKOUT_ENROLLMENT"
     --evidence "$STAGE_EVIDENCE_DIRECTORY" --attempt "$ATTEMPT"
     --writer-uid "$MIGRATION_WRITER_UID" --ledger-digest "$LEDGER_DIGEST")
   "${migration[@]}" > "$MIGRATION_PREVIEW"
   jq -j '.requestBody' "$MIGRATION_PREVIEW" > "$REVIEWED_MIGRATION_BODY"
   ```

   `requestDigest` covers the exact pre-defaulting HTTP body, including its
   final LF. `destination-enrollment-digest` covers the canonical V1 bytes of
   the complete Operations enrollment record, with the `sha256:` prefix.
   Preview binds that digest and the attempt to the request annotations and
   the admission policy for the one fixed Job slot in `perf-platform`. Retain
   the reviewed enrollment and authorize the request only after reviewing its
   pin. Preview makes only target reads.

5. The DBA prepares the private version 2 observation described below. Use
   the enrolled `Database` issuer and the same ES256 owner JWT procedure
   described below.
   Build the signed subject from
   `{"targetUid": TARGET_UID, "migration": SCOPE, "observation": RESULT}`.
   `SCOPE` is the preview object with `requestBody` and `admission` removed.
   Use the retained V1 encoder and the RFC 6920 SHA-256 Named Information URI,
   as for stage evidence. Supply the signed token in the observation's `jwt`
   field.

6. From an empty working directory with the same retained inputs and registered
   reader, invoke recovery. Restore the original reviewed Operations
   enrollment from private custody. Recovery requires the enrollment digest
   already bound by the approved admission policy and the accepted Job.
   An attempt approved without the pin stays held for owner review.

   ```bash
   "${migration[@]}" --authorization "$MIGRATION_AUTHORIZATION" \
     --recover "$MIGRATION_DATABASE_OBSERVATION"
   ```

   The installed command checks the original Job, approved request, signed
   database identity, ledger inventory, session and transaction consistency. It
   rechecks the Job and reports
   `migration ledger attribution is held pending Deploy review` with a
   nonzero exit status even when those read-only checks pass. The independent
   DBA still supplies the retained evidence. Treat the response as a hold.

   When the Job is absent after an uncertain create, preserve the original
   authorization and target state. Recovery reports the hold using reads only.
   Operations and the DBA reconcile the original Kubernetes RequestResponse
   audit record with an independent, read-only query of the destination ledger
   and its application times. Current Job absence alone cannot establish
   whether a create or SQL transaction succeeded. Keep the hold if either source
   is inconclusive, including after a target restore or policy withdrawal.
   Any later attempt needs separately reviewed authority.

#### Database transaction evidence for a disposable migration

`preparation-migration-effect-attribution` is a **custom, pending,
proposal-only** rule. The wheel excludes the offline model. The installed
command validates the evidence and holds the attribution verdict. The
proposed correlation is exercised in the recorder. Deploy disposition and
qualification of the independent producer remain due.
[#119](https://github.com/stanimirivanov/perfeng-deploy/issues/119) · [#121](https://github.com/stanimirivanov/perfeng-deploy/issues/121)

**Installed recovery and audit scope.** For [audit #73](https://github.com/stanimirivanov/perfeng-deploy/issues/73),
trace `perfeng-install observe-migration` from the [session adapter](../src/handoff/installer/_migration.py)
through [read-only recovery](../src/handoff/_migration.py) and the
[Database evidence checks](../src/handoff/_migration_result.py).
The session first recovers the two prerequisite Jobs. Database signs the
expected inventory for the selected image, revision, destination, attempt
and writer. A second signature covers the observation and the resulting
migration request scope. The lower-level `handoff migration` recovery
interface shares the same Job and observation checks. Neither interface
writes a checkpoint or authorizes schema qualification.

The accepted standard rows cover distinct facts. `checkout-stage-owner-jwt`
authenticates the signer and claims. `preparation-migration-admission`
and `preparation-migration-job` cover the guard and original object.
`preparation-migration-database-identity` and `preparation-migration-ledger`
cover the destination and transaction observations. All can agree when a
competing migrator commits the rows and the original Job succeeds as a no-op.
Deploy owns the additional decision about which attempt caused the effect.
The following checks have different consequences for that decision.

| Evidence available to the reviewer | What it establishes | What remains held |
| --- | --- | --- |
| [Database capture review](https://github.com/stanimirivanov/perfeng-deploy/pull/215) | The checkout tool checks the signed inventory, preview, socket, log entries and each row’s transaction against the capture. | The unsigned fragment cannot authenticate the capture or establish that the original Job owned that socket. |
| [Admission and withdrawal replay](https://github.com/stanimirivanov/perfeng-deploy/pull/216) | The offline comparison checks the independent approval record and access changes on every listed replica. | It grants no target access. Even native admission evidence under [#120](https://github.com/stanimirivanov/perfeng-deploy/issues/120) cannot identify the SQL writer. |
| Installed observation with a matching UID, signed inventory and plausible row times | The installed verifier requires the committed transaction inside the signed snapshot bounds. Its low 32 bits must match the logged INSERT and every row’s `xmin`. The TLS authorization and completed INSERT must identify one session and peer with increasing log line numbers. The signed Pod socket must match that peer and the enrolled server. Every row must fall within both the socket lifetime and the logged interval. | Neither a single transaction nor matching timestamps prove which Pod wrote the rows. No C11 checkpoint is issued. |
| Recorder with a successful Job and a competing writer | Installed recovery rejects the signed socket mismatch despite the matching ledger. The excluded model independently rejects the other session’s INSERT. | Only the excluded model reports attribution on matching records. Even its matching checkpoint sets `eligibleForC11` to `false`. |

For [#121](https://github.com/stanimirivanov/perfeng-deploy/issues/121), Deploy
must decide whether to accept that correlation for a specified implementation
and target, require conditions, or replace it. Record the decision link, scope,
limits and review date in the inventory if accepted. Keep the owner decision
separate from the independent #73 audit and from rehearsal authorization.

Reproduce the two installed holds, the competing-writer control and the
unsigned producer checks from the checkout with the staged release tools.

```sh
uv run --locked --extra publisher pytest -q tests/migration/test_session.py tests/migration/test_recovery.py tests/migration/test_attribution.py tests/migration/test_producer.py tests/migration/test_readback.py tests/preparation/test_migration_guard.py -k 'not test_native_migration_denials and not test_retained_migration'
```

The [declaration preflight](decisions/0004-standard-substrates.md#check-the-declaration-before-delivery)
must reach the attribution hold through both interfaces in the reviewed
wheel. It also runs the competing-writer and original-attempt transaction
cases from the checkout against that wheel. The recorder, Database producer
and admission replay must remain outside the wheel. An input error or a
skipped boundary case leaves the boundary unverified.
Keep #121 pending for the Deploy decision described below. Before changing
either route under [#21](https://github.com/stanimirivanov/perfeng-deploy/issues/21),
review the exact implementation and evidence with the owner and update the
inventory, declaration and wheel checks together. No acceptance or expiry
has been recorded.

| Fact | Producer | Verification |
| --- | --- | --- |
| Approved release, retained migration member and due preparation inputs | Deploy publishes the member and descriptor. Operations approves release and target. The stage owners provide their respective evidence. | `handoff migration` verifies the approved checkout and retained member, then checks the due `preparation` stage on the registered target. |
| Destination, writer and approved request | Operations enrolls PostgreSQL and the Job controller using DBA and Infrastructure pins. Kubernetes supplies the creator ServiceAccount UID. The installer previews the exact Job bytes and policy. | Recovery binds the enrollment digest, request digest, attempt and creator to the reviewed policy and binding that Infrastructure installed. It compares current policy identities and reads the registered target through the captured reader connection. |
| Original Job and success window | The API assigns the UID on CREATE and serves the retained Job. The Job controller records status. Infrastructure retains the original CREATE audit event. The DBA projects the response UID into signed evidence. | The installer checks the live Job against the reviewed request and compares its UID with signed `result.jobUid`. It checks the signed CREATE against the approved creator, attempt and request digest. Completion requires the JSON integer `1` in `status.succeeded`, exactly one `Complete=True` condition and consistent controller conditions as described below. Recovery uses the raw response from the same named Job GET twice, preserving numeric types that the kubectl JSON printer can change. Both reads must agree on UID and status, including JSON value types. |
| Signed destination and ledger | The DBA independently verifies the enrolled TLS destination, reads PostgreSQL logs and ledger and signs the projection with the enrolled Database key. | PyJWT verifies the enrolled issuer, audience, subject and validity. The installer compares the destination pin, checks the exact ordered versions and checksums, and bounds each application time by the Job window, the observed socket lifetime and the logged interval from TLS authorization through the last INSERT millisecond. It exits with `migration ledger attribution is held pending Deploy review`. |
| Source of the writing session and committed rows | Infrastructure supplies the independently created, controller-owned Pod, CA and socket records. PostgreSQL supplies the authorized TLS session, completed INSERT's XID, snapshot bounds, commit status and per-row `xmin`. | The offline model joins the original Job to its Pod, the Pod's socket to the PostgreSQL session, and the session's completed INSERT to the committed transaction and every row's `xmin`. It reports attribution only after the installed readback reaches its hold and these joins agree. |

The retained database-roles, keycloak-database and migration Jobs have
`backoffLimit: 0`. The installer reads each original Job with a named raw
API GET so the JSON printer cannot turn a fraction into an integer. It
requires the JSON integer `1` in `status.succeeded`, one `Complete=True`
condition and no conflicting conditions. The next claim seal and POST
remain blocked until the preceding Job and its independent database
checks pass. Migration preview rechecks both early Jobs.

Each Job requires one
success and no active, terminating or failed Pods. Each of `status.active`,
`status.terminating` and `status.failed` may be absent or the JSON integer
`0`. A positive count contradicts completion. Negative counts,
`null`, `false`, `0.0` and `"0"` are invalid. Recovery stops on a conflicting
first read even when the signed ledger matches.

A terminated Pod may still be awaiting inclusion in the counters.
If present, `status.uncountedTerminatedPods` must be an object containing
only optional `succeeded` and `failed` lists, both empty. An empty object
is valid. Preserve any outstanding UIDs for Infrastructure review.

For all three Jobs, each condition type must appear at most once.
Use the original status strings `True`, `False` or `Unknown`. If present,
`Failed`, `FailureTarget` and `Suspended` must each be `False`.
`SuccessCriteriaMet` must be `True` when present and cannot substitute for
`Complete=True`. The installer holds on duplicate, malformed or conflicting
conditions even when both Job reads agree.

Offline attribution independently checks the recorded Job conditions,
all four Pod counts and both uncounted UID lists. Even with zero failures,
a pending UID prevents attribution, including the original Pod’s own UID.
A matching transaction cannot establish that the original Job completed.
Keep the original status and signed observation together for review.

**Operations enrollment.** Before preview and request approval, store
`migration-destination.json` in the same private checkout enrollment as the
DBA's public signing key. Use
`{"schemaVersion":2,"targetUid":TARGET_UID,"jobControllerUid":CONTROLLER_UID,"destination":DESTINATION}`.
`TARGET_UID` is the registered Kubernetes `kube-system` namespace UID.
Obtain `CONTROLLER_UID` from Infrastructure's enrollment of the API-issued
UID of the `kube-system/job-controller` ServiceAccount before the run.
The target uses `kube-controller-manager --use-service-account-credentials`
and reserves that identity for the native Job controller. Recovery consumes
the pinned UID from the preserved enrollment. Targets on another controller
credential profile stay held. Use these sources for the destination fields.

| Field | Source |
| --- | --- |
| `database`, `schema` | `perfeng` and `perfeng_control` |
| `systemIdentifier`, `databaseOid` | Canonical decimal string from `pg_control_system().system_identifier` and JSON integer OID from `pg_database` for `current_database()` |
| `tlsHost`, `tlsPort`, `tlsMode` | DNS name and integer port in the reviewed Job connection and `verify-full` |
| `tlsCaDigest` | SHA-256 of the exact reviewed CA PEM bytes intended for the Job, with the `sha256:` prefix |
| `serverAddress` | The single registered PostgreSQL server IP in canonical numeric form, matching the direct route and `inet_server_addr()` |

Operations obtains the destination pins from the registered disposable
service and DBA before preview, using the reviewed Job endpoint and CA and
the initial database identity. Preserve that approved record independently
from the later observation and keep it available for recovery.
Use a fresh primary and preserve its identity, address, trust material and
history through readback. A failover, clone, restore, CA change, or uncertain
destination history holds the result for owner review.
[libpq TLS](https://www.postgresql.org/docs/17/libpq-ssl.html) · [Control data and session information](https://www.postgresql.org/docs/17/functions-info.html)

**Infrastructure capture.** Retain the successful `audit.k8s.io/v1`
RequestResponse Job create event at `ResponseComplete`. Require the reviewed
creator username and UID, the reviewed request object, status 201 and a
`batch/v1` Job response with the reviewed namespace and name. The DBA takes
`jobUid` from `responseObject.metadata.uid`. Audit objects expose parsed JSON.
Compare the parsed request object with the retained pre-defaulting object and
check the digest on the independently retained outgoing bytes. Retain the
separate RequestResponse Pod create event at `ResponseComplete`. Require the
authenticated `system:serviceaccount:kube-system:job-controller` username and
the enrolled ServiceAccount UID, with impersonation absent. Use the returned
Pod's namespace, UID and controlling Job owner reference. Bind the runtime
Pod UID and IP to that returned UID. Confirm the returned Pod and observed
container match the reviewed Job template, including the image and command.
Rule out a replacement Pod, extra containers, exec, attach, ephemeral-container
injection, host networking, and other use of its network namespace during
this interval.

Measure the exact PEM bytes at `/etc/perfeng/postgres-trust/ca.pem` from the
reviewed container's mounted filesystem after the Pod create audit completes
and by the time the reviewed process starts. This is the path in the
approved Job's `sslrootcert` option. Preserve the observed Pod UID, path,
UTC time and SHA-256 digest of those bytes. Independently retain a precise
node-side process start observation tied to the CRI sandbox, container ID
and reviewed migration executable. The observation must mark the process
start boundary itself, when the executable can first begin reading its CA.
Tie that start to the original Pod and the socket it opened. Independently
establish that the same bytes persisted through PostgreSQL TLS authorization.
Retain either
proof of an immutable CA with the same object UID, mount and no replacement
across the interval, or a direct observation of the mounted bytes covering
the interval. Preserve the latest time covered by that proof, which must
reach the end of the PostgreSQL authorization log's millisecond. Hold if the
mount, process or time interval cannot be tied to the original Pod and socket.

Infrastructure retains `mount.json` independently of the signed observation.
Record the measured absolute `path`, unprefixed hexadecimal SHA-256 `digest`,
UTC measurement time `observedAt` and last instant of proven continuity
`unchangedThrough` with the original container and sandbox identifiers.
Record the clock samples `time` and `monotonic` as integer nanoseconds
for process correlation. Keep them separate from the measurement time.
Preserve the timestamp text when projecting these
fields into `mountedCa`. Replay requires an exact match, even if a different
time would also fall within the allowed interval. Retain the underlying
continuity proof for independent review. A matching export alone cannot
establish that no replacement occurred.

Installed recovery checks the signed `mountedCa` record against the enrolled
`tlsCaDigest` and the reviewed `sslrootcert` path. The mount and connection
must both identify the original Pod. The measurement cannot precede Job
start or the Pod CREATE response. Measure by process start and require
that start no later than socket opening. The socket must open before the
end of the logged TLS authorization millisecond. For an authorization at
`00:00:01.050 UTC`, continuity must reach at least `00:00:01.051 UTC`.
Infrastructure still verifies the original bytes and continuous coverage.
The signed timing checks alone cannot prove which process wrote the rows.

For offline replay, Infrastructure retains the complete node execution
export in `exec.txt` alongside the original trace. Start capture before
creation and cover the connection through closure. Do not select only the
expected executable or PID. Keep one event per line in this form, with
command name, node PID, CPU and monotonic seconds.

```text
migrate 123 [000] 0.925: sched:sched_process_exec: filename=/usr/local/bin/migrate pid=123 old_pid=123
```

Preserve both PID fields when present. Replay also accepts the earlier
format ending at the filename. The event PID must agree with the header.
Require exactly one execution of the reviewed binary by the measured PID
and compare its time with the signed process start using the clock offset
in `mount.json`. Reject another execution involving that PID, a PID change,
a second migration process, loss markers or unrecognized records. Unrelated
processes can coexist in the trace. Infrastructure must independently
check capture completeness and clock alignment before signing.

Arm node-side TCP capture before creation. Retain the Kubernetes/CRI sandbox
identity and node-side CNI interface binding for the Pod UID, and the TCP
handshake and closure with numeric addresses, ports and UTC times on that
interface. Preserve the native capture and matching sandbox record in private
Infrastructure custody. The source address and port must reach PostgreSQL
unchanged. Require one direct path to the enrolled server, anti-spoofing and
unambiguous Pod address and connection ownership. Do not sign evidence from
a proxy, NAT, a reused address or tuple, or a gap in Pod or network capture.
Synchronize the Kubernetes, capture and PostgreSQL clocks before the run.

For offline replay, retain the complete ordered TCP export in `tcp.txt`.
Do not select only the signed connection. Preserve both directions and
all interfaces in the capture interval. Each line uses this numeric format
with epoch seconds, the node interface index and link address, and the TCP
flags. Keep the comma following the flags. The example uses synthetic values.

```text
1767225601 ifindex 5 link 10.244.0.17.41512 > 10.0.0.6.5432: Flags [S],
1767225603 ifindex 5 link 10.244.0.17.41512 > 10.0.0.6.5432: Flags [F.],
```

Preserve all fractional digits in the TCP and execution exports. Replay
compares the client SYN, client FIN and clock-adjusted execution start
without rounding. The signed window uses microseconds. For example,
`1767225601.000001000` is exactly representable, but
`1767225601.000000100` leaves the attempt unverified. Keep the original
records for review if any boundary cannot be represented exactly.

Replay checks traffic involving the Pod IP or its interface and the enrolled
server address or PostgreSQL port. It requires the same interface, link and
endpoint pair in either direction, one client SYN followed by one client
FIN with ACK at the signed times, and no reset. An extra or incomplete flow,
an unparseable record or a repeated boundary leaves the attempt unverified.
Infrastructure must independently establish capture completeness and custody.
These records alone cannot identify the process that owned the socket.
[Kubernetes audit v1](https://v1-35.docs.kubernetes.io/docs/reference/config-api/apiserver-audit.v1/) · [Controller ownership](https://v1-35.docs.kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/) · [Controller credentials](https://v1-35.docs.kubernetes.io/docs/concepts/security/security-checklist/)

**DBA capture.** Use a separate read-only identity over libpq
`sslmode=verify-full` with the reviewed CA bytes, DNS name and enrolled
numeric server address. The observer needs CONNECT and access to the named
identity and snapshot functions. After the Job, the observer needs USAGE on
the migration schema and SELECT on its base ledger to read `xmin`. Arrange
that access through the DBA for the authorized disposable database. Do not
pre-create the schema to grant the observer access.

Before any authorized attempt, arrange for `logging_collector=on`,
`log_destination=jsonlog`, `log_connections=on`, `log_timezone=UTC`,
`log_hostname=off` and `lc_messages=C`. For the
disposable migration login and database use `log_statement=none`,
`log_min_duration_statement=0` and `log_parameter_max_length=0`. Preserve the
original server logs including rotations. Retain the authorized TLS
connection record and every completed ledger INSERT on that session.
The signed projection includes the last INSERT. The independent capture
must retain all of them so Database can check their count and order.
Before producing the fragment, check the authorization and every INSERT,
including intermediate records omitted from the signed projection. Each
jsonlog timestamp must match `YYYY-MM-DD HH:MM:SS.mmm UTC`, with exactly
three fractional digits. If a timestamp differs, hold and recover the
original logs. Never pad, round or truncate a timestamp to make it fit.
The duration record follows the extended-protocol Execute and
contains the assigned transaction ID. An application name, statement seen
before execution, or COMMIT message alone cannot establish that the ledger
rows were inserted by the session.
[PostgreSQL JSON log](https://www.postgresql.org/docs/17/runtime-config-logging.html#RUNTIME-CONFIG-LOGGING-JSONLOG)

Take the following snapshot before the audit's create request and repeat it
after observing Job success, each in a repeatable read, read-only
transaction. The pre-run schema OID must be NULL.

```sql
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT clock_timestamp(), pg_snapshot_xmax(pg_current_snapshot())::text,
       to_regnamespace('perfeng_control')::oid;
SELECT current_database(), oid, inet_server_addr(), inet_server_port()
  FROM pg_database WHERE datname = current_database();
SELECT system_identifier::text FROM pg_control_system();
SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid();
-- Run these queries in the post-run transaction after reading the last INSERT log event.
SELECT pg_xact_status(:'xid8'::xid8);
SELECT version, sha256, applied_at, xmin::text
  FROM perfeng_control.schema_migrations ORDER BY version;
COMMIT;
```

For `xid8`, resolve the log's 32-bit `txid` to the sole transaction ID in
the range from the pre-run snapshot's `xmax` inclusive to the post-run
snapshot's `xmax` exclusive. The range must span fewer than 2^32 IDs. The
status must be `committed` and every visible row's `xmin` must equal the
logged 32-bit XID. The installer checks the signed bounds, pre-run schema
absence, commit status, INSERT transaction ID and every row together.
Missing fields in an older observation leave the attempt held. Database
must review the original records before signing a replacement observation.
Do not rerun the Job to fill gaps. Preserve original application times. Refuse ambiguous
times, evidence of ledger rewrites or an unavailable commit status. Each
ledger application time must fall within both the observed socket lifetime
and the PostgreSQL log interval. The Database producer and offline attribution
model use the later of socket opening and logged TLS authorization as the
inclusive start. They use the earlier of socket closure and the end of the
last INSERT millisecond as the exclusive end. Preserve the exact socket
timestamps even when the log and socket events share a millisecond.

Installed migration recovery compares times at microsecond precision.
This applies to the Job, audit, mount, socket, snapshot and ledger times.
Additional fractional digits must all be zero. For example, a socket
opening at `10:00:01.050000100Z` would appear simultaneous with a row
at `10:00:01.050000Z` if truncated. Recovery holds instead. Preserve the
original timestamps, including offsets and trailing zeros. The PostgreSQL
jsonlog records still require exactly three fractional digits.

For example, if the last INSERT log shows `10:00:01.000 UTC` and the socket
closes at `10:00:01.000500 UTC`, a row at `10:00:01.000499 UTC` can qualify.
A row at closure cannot. Take the post-run observation only once the socket
has closed and the entire INSERT millisecond has elapsed, in this case
at or after `10:00:01.001 UTC` if Job success has already been observed.
The positive offline report preserves the original ledger timestamps.

For the retained Job, recovery requires explicit whole seconds in both
`status.startTime` and `status.completionTime`. Use the original timestamps
with `Z` or a numeric offset (`±HH:MM`). Any fractional digits must all be zero.
Recovery uses the next second as an exclusive bound. For example, accepting
completion at `10:00:02.000001Z` would incorrectly admit an INSERT logged
at `10:00:03.000 UTC`. Audit and database evidence retain their finer
timestamp precision.

Offline attribution independently checks both Job timestamps before
crediting any rows in the recording. Start must be at or before completion,
and both times must allow adding one second. If either check
fails, retain the original Job status for Infrastructure review. A passing
recording cannot authorize migration submission or a C11 checkpoint.

Installed recovery also compares the signed `after.observedAt` with the
retained Job's `status.completionTime`. It rejects an earlier instant even
when socket closure and the last INSERT both precede the snapshot. Kubernetes
records completion to whole seconds. A snapshot at that timestamp or later
in the same second can pass this check. Equal timestamps cannot establish
event order. Database must still take the snapshot after observing Job
success and retain the original evidence.
[Transaction functions](https://www.postgresql.org/docs/17/functions-info.html#FUNCTIONS-PG-SNAPSHOT) · [Row system columns](https://www.postgresql.org/docs/17/ddl-system-columns.html)

**Signed projection.** The DBA checks the retained originals and signs a
`result` object with the following fields. Keep originals and the JWT in
approved private custody. The signature authenticates the DBA and the
retained release, target, destination enrollment digest, request digest and
attempt.

| Field | Contents |
| --- | --- |
| `schemaVersion`, `jobUid` | Integer `2` and the response object's Job UID from the original audit event |
| `destination` | Independently observed fields with the same names as the Operations enrollment. Use observations from the verified TLS session and PostgreSQL queries. |
| `audit` | Original event fields `auditID`, `stage`, `verb`, `requestURI`, `requestReceivedTimestamp` and `stageTimestamp`, integer `code` from `responseStatus.code`, `username` and `creatorUid` from `user`, and the verified `attempt` and `requestDigest` |
| `pod` | Runtime `uid` and numeric `ip`, and `namespace` and the controlling `controller` owner reference from the Pod create response. Include `apiVersion`, `kind`, `name`, `uid`, `controller` and `blockOwnerDeletion` in the owner reference. |
| `pod.createAudit` | Event fields `apiVersion`, `kind`, `auditID`, `level`, `stage`, `verb`, `requestURI`, `requestReceivedTimestamp` and `stageTimestamp`, integer `code` from `responseStatus.code`, `username` and `creatorUid` from the authenticated `user`, and `impersonatedUser` as JSON null when absent in the original event. Use `responseApiVersion`, `responseKind` and `responseUid` from the returned Pod. |
| `mountedCa` | `podUid`, `path`, SHA-256 `digest` with `sha256:` prefix, `observedAt`, `containerStartedAt` and `unchangedThrough` from Infrastructure's mount measurement, process start and continuity evidence |
| `connection` | `podUid`, `sourceAddress`, integer `sourcePort`, `destinationAddress`, integer `destinationPort`, `openedAt` and `closedAt` from Infrastructure |
| `authorized`, `execute` | PG17 JSON log entries for the authorized TLS connection and the last completed `INSERT INTO perfeng_control.schema_migrations(version,sha256) VALUES ($1,$2)` Execute. Retain `timestamp`, `session_id`, positive integer `line_num`, `user`, `dbname`, `remote_host`, integer `remote_port`, `error_severity` and `message` for each, and integer `txid` for `execute`. |
| Both `before` and `after` | Each snapshot must include its own `systemIdentifier` string, integer `databaseOid`, database name `db`, `serverAddress`, JSON boolean `ssl` set to true and `readOnly` set to the string `on`. |
| `before` | `observedAt` and canonical decimal string `xmax` from the pre-run snapshot, with `schemaOid` set to JSON null from the schema absence query |
| `after` | `observedAt` and canonical decimal string `xmax` from the post-run snapshot, with `transaction` containing decimal string `xid` and the text `status` from `pg_xact_status` |
| `rows` | Ordered ledger with `version`, `sha256`, exact timezone-qualified `applied_at` and integer `xmin` per row |

Installed recovery checks each signed snapshot against enrollment. Preserve
the canonical server IP as observed, either bare or with its full host
prefix (`/32` for IPv4 or `/128` for IPv6). A matching top-level
`destination` cannot replace missing or conflicting snapshot fields.
Recover the original read-only TLS observations before signing again.

Retain exactly the listed Job audit fields in `result.audit`. The installed
verifier requires a successful `create` at `ResponseComplete` with integer
status 201. Only the reviewed namespace’s Job collection URI and its
`?timeout=20s` variant qualify. The request must follow the pre-run snapshot
and precede the end of the Job’s recorded start second. The response time
cannot precede the request. The creator must match the reviewed ServiceAccount
name and UID. Compare the attempt and digest with the retained request.
These checks establish consistency of the signed projection. Infrastructure
and Database must still compare the original RequestResponse event, including
the absence of impersonation, with the retained Job and exact request bytes.

Retain exactly the listed owner reference and Pod audit fields. The installed
verifier requires the original Job name and UID, both owner flags set to
true, and a distinct Pod UID in the reviewed namespace. The Pod CREATE
must have its own audit ID, the enrolled Job controller identity, an explicit
null impersonation field in the projection and a successful 201 response for
that Pod on the namespace's bare Pod collection URI. The request cannot
precede the Job request. The Pod response must follow or coincide with its
request and precede the end of the Job's completion second. The Job CREATE
response can arrive after the controller starts the Pod. Compare both
original events independently before signing. These checks cannot identify
the process that opened the PostgreSQL connection.

Use timezone-qualified timestamps for audit, capture and SQL observations.
Keep the PostgreSQL JSON log's UTC timestamp text as emitted. The installed
verifier requires the same session ID, client IP and port, migration role
and database on both LOG records. The authorization line must precede the
INSERT line, even when timestamps share a millisecond. Keep the pre-run
snapshot before authorization and the post-run snapshot after the final
INSERT millisecond. These two signed records cannot establish Pod ownership
or exclude another session in the complete capture. A successful
Job that observed rows written by another migrator has no completed INSERT
on its own session. The offline model refuses attribution if the origins or
transaction IDs differ.

Installed recovery requires the signed Pod IP and connection source address
to match the numeric client address on both server records. Match the source
port to the logged client port and the destination address and port to the
enrolled PostgreSQL endpoint. Both ports must be JSON integers.
The completed INSERT must be logged before the end of the Job completion
second. The socket must close after opening and after the logged INSERT
timestamp, by the post-run snapshot. Closure can fall later in the same
millisecond as the INSERT. Each row must have been applied at or after
opening and strictly before closure. Keep the complete network capture
and server logs for independent review even when the signed fields agree.

**Producer status and evidence limits.** The maintained procedure specifies
the capture and projection contract. The repository has no maintained
producer that reads a real Kubernetes audit stream and emits a signed DBA
observation. The recorder captures a synthetic RequestResponse Job event
before it simulates writes and independently of the client's lost response.
Its fixture projects the audit Job response UID and signs the evidence for
the installed command. The recorder attributes the original Job. Changing
only the CREATE response UID changes only the signed `jobUid` and holds at
the installed UID check. A conflicting signed creator, attempt or request digest stops at the audit
check. The signed different-destination case holds at the
enrollment check. A competing migrator can leave the expected rows during
the Job window while the original Job succeeds as a no-op. The installer
refuses a different peer at the socket check. The offline model also
refuses the conflicting PostgreSQL session. Recovery creates zero
additional Jobs in these cases.

The #21 disposable rehearsal joined the native Job and controller Pod CREATE
responses to the container's measured CA, executable start and TCP connection.
The independent PostgreSQL reader observed an empty schema before the Job and
compared the ordered ledger with the selected image revision after it. All 30
completed INSERTs on the original TLS session shared the committed XID on
every row. See [the qualification evidence](https://github.com/stanimirivanov/perfeng-deploy/issues/21).
**Offline signed replay for [#119](https://github.com/stanimirivanov/perfeng-deploy/issues/119).**
Before any separately approved rehearsal, Operations must retain the
independent enrollment directory outside the capture. Pin the destination,
controller UID and Database public key there and obtain the signed expected
ledger for the exact release and attempt. Database must be able to supply a
current version 2 signature over the original observations. Arrange complete
Job and Pod audit, runtime and PostgreSQL log coverage before the run.
Even disposable target reads require separate authorization.

For both #21 and the separately approved #120 positive control, set
`PERFENG_MIGRATION21_ENROLLMENT` to that directory. It must contain
`migration-destination.json`, `migration-ledger.json` and
`stage-owner-jwks.json`. Check custody, release approval and target identity
independently. For #21, set `PERFENG_MIGRATION21_EVIDENCE` to the private
capture directory. Keep these records there.

- Retain `final-preview.json`, the exact `request.json`, `Job-audit.json`,
  `job.json`, `Pod-audit.json`, `pod.json`, `mount.json`, `exec.txt` and
  `tcp.txt` from the same execution. Preserve the complete Pod CREATE
  `responseObject.spec` and the observed Pod spec and container statuses.
  Replay requires exactly one regular container in each spec with the
  retained Job's name, image and command for that container, and no added
  arguments, init containers, ephemeral containers or host networking.
  Keep the full volume and volume mount lists in both Pod records.
  Replay compares them with the retained Job template, including the CA
  ConfigMap, key, file path and read-only flag.
  Match the status name and container ID to the reviewed container and
  node record. Preserve the original records even if a field is missing.
  These snapshots cannot exclude intervening exec or attach activity.
- Keep the Database-signed `migration-observation.json` containing `result`
  and `jwt`. Preserve the full snapshot fields and original log entries
  from the Database fragment, including session line numbers. Retain
  `expected.json`, `before.json`, `post-readback` (snapshot then ordered
  rows), `commit.json` and the complete `postgres.jsonl` independently.

Run `pytest -q tests/migration/test_readback.py::test_retained_migration_original_transaction`.
Replay checks the inventory and observation signatures, the stored Job and
audit UID, controller identity, Pod ownership, image, measured CA, process execution and socket.
Replay selects the PostgreSQL session from the recorded Pod source address
and port on the enrolled destination. It rejects a second session on that
socket, a changed peer, role or database within the session, or another
session logging a ledger INSERT for the same transaction. Unrelated sessions
on other sockets with distinct transactions can coexist in the capture.
It reconstructs the Database fragment and compares every signed row and
application time before the offline transaction correlation. The old unsigned
`observed-result.json` alone cannot pass. A missing, expired or inconsistent
record leaves the case unverified. Ask the owner to reconcile the original
records. Never recreate the Job to obtain evidence.

For a synthetic comparison without any target, run
`pytest -q --disable-socket tests/migration/test_readback.py::test_signed_replay tests/migration/test_readback.py::test_replay_checks_complete_server_log tests/migration/test_readback.py::test_replay_checks_complete_network_capture`.
A pass issues no installed checkpoint and grants no permission to submit.

For v1.35, compare the Job CREATE audit request with the decoded, defaulted
form. Independently hash the exact outgoing body. The qualified writer uses
a 20-second request timeout, which appears in the audit URI. The persisted
Job can omit the unset Pod template creation timestamp. This rehearsal
qualifies a disposable database effect. The installed submission and
positive attribution decisions remain held.

#### Offline dispatch proposal for Deploy review

`preparation-migration-dispatch-hold` is **custom, pending, proposal-only**. Only the
synthetic TLS loopback recorder exercises this policy. The candidate model
and transport live under `tests/` outside the installer package. They can
use only the recorder endpoint, its pinned test certificate and synthetic
credentials. The installer exposes no claim write or Job POST. The separate
native ConfigMap and admission profiles described here remain proposed
enrollment for an eventual qualified writer.
[#117](https://github.com/stanimirivanov/perfeng-deploy/issues/117)

- **Claim and writers.** Infrastructure would enroll one
  `perf-platform/perfeng-checkout-439-migration-dispatch` ConfigMap with
  `immutable: false`, the exact Job request digest, and no owner reference.
  Operations would pin the enrolled UID, resourceVersion and digest. After
  enrollment Infrastructure would activate a typed ValidatingAdmissionPolicy
  with a fail-closed Deny binding. The dedicated
  `perf-platform/checkout-migration-creator` ServiceAccount would get a
  `resourceNames`-scoped ConfigMap update grant. The policy would pin its
  username and UID, permit only the immutable transition with unchanged data,
  and deny creation, deletion and replacement while the binding stays active.
  The registered reader would have only named read access.
- **Kubernetes guarantees.** A PUT carrying the observed resourceVersion
  gets conflict detection. An immutable ConfigMap prevents data changes and
  reversal of immutability. Kubernetes permits delete/recreate in general, so
  continuous admission and UID pinning are required. Job names are unique
  within the namespace while the Job exists. The claim update and Job create
  are separate API operations.
  [API updates](https://v1-35.docs.kubernetes.io/docs/reference/using-api/api-concepts/#updates-to-existing-resources) ·
  [Immutable ConfigMaps](https://v1-35.docs.kubernetes.io/docs/concepts/configuration/configmap/#immutable-configmaps) ·
  [Admission actions](https://v1-35.docs.kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/#validation-actions) ·
  [Object names](https://v1-35.docs.kubernetes.io/docs/concepts/overview/working-with-objects/names/)
- **Installer rule under review.** Only the process receiving an acknowledged
  immutable transition for the same UID and digest with a new resourceVersion
  may send the Job POST. A later GET supplies observation only. If the update
  commits and its reply is lost, the claim stays consumed and there are zero
  Job POSTs. If the sender pauses after acknowledgement, an independent process
  still holds. The original process can send once if it resumes. If it exits
  without sending, the claim stays consumed and there is no Job to adopt.
  An update that never commits can leave an eligible claim. Under this rule
  that invocation could not have sent a Job. The operator still starts with
  read-only reconciliation after every uncertain write.
- **Offline evidence.** `tests/migration` starts fresh processes in
  separate directories against one recorder. Replay with
  `uv run --locked --extra publisher pytest tests/migration/test_submission.py tests/migration/test_recovery.py`.
  A duplicate field, numeric immutable flag or missing resourceVersion in the
  claim acknowledgement leaves zero Job POSTs, accepted UIDs and effects.
  A lost create reply followed by an absent Job has two recorded histories.
  Loss before acceptance gives one Job POST, zero accepted UIDs and zero effects.
  Disappearance after commit gives one Job POST, one UID and one database
  effect. Neither history permits a second POST with the original authority.
  These synthetic counts cannot qualify native admission.
- **Concurrency.** Two simultaneous writers with the same enrollment
  attempt two conditional updates. Exactly one is accepted and only that
  invocation sends a Job POST. Pausing the winner keeps the other writer at
  reads only. Resuming the winner produces one POST and one synthetic effect.
  Stopping the winner before submission produces zero POSTs and zero effects.
  When a Job exists after a lost create reply, installed recovery checks the
  original UID against signed synthetic ledger evidence and holds the verdict.
  The offline attribution model separately exercises correlation of those
  recorder facts.

- **Connection binding.** The TLS loopback model flattens the selected
  synthetic writer configuration once. Before updating the claim, it uses
  that binding to check the registered `kube-system` UID and the approved
  ServiceAccount username and UID in a Kubernetes SelfSubjectReview. The
  identity review is a nonpersistent diagnostic POST. The model uses the same
  endpoint, CA and credential for the claim and one Job POST, with redirects
  and automatic resends disabled. The regression replaces the writer
  kubeconfig, credential and original CA file at two points in separate trials.
  One swap follows identity verification and the other follows acknowledgement
  of the claim just before Job creation. Each original endpoint sees one claim
  update and one POST with the exact reviewed Job bytes. The replacement
  receives zero requests. Duplicate UID fields in either the cluster response
  or the identity review stop the model before either write. Run
  `uv run --locked --extra publisher pytest tests/migration/test_connection.py`
  to repeat these synthetic checks. A separate installed CLI test gives the default and
  registered reader contexts different endpoints and observes GETs only on
  the registered endpoint. [#118](https://github.com/stanimirivanov/perfeng-deploy/issues/118)

Recommend reviewing the one-shot ConfigMap rule for a future disposable
rehearsal. It favors holding an uncertain attempt over automatic progress. A
crash or lost claim response can consume the slot before a Job exists. The
model relies on compliant clients and preserved target state. The claim does
not enforce the sequence for a direct Job API caller, fence a paused writer
across grant withdrawal, or survive restoration to a pre-claim snapshot.
The recorder models admission and SQL effects. For **8 January 2027**, or
before any mutating disposable rehearsal if earlier, recommend that the
Deploy owner review a conditional decision limited to one named disposable
Kubernetes v1.35 and PostgreSQL 17 target. Require Infrastructure evidence
of the exact policy, creator grant, acknowledged claim and revocation/drain
behavior, plus a qualified independent DBA producer and positive and negative
transaction evidence from that target before enabling either rule in the
installer. The date is a review proposal and both decisions remain pending.
[#118](https://github.com/stanimirivanov/perfeng-deploy/issues/118) ·
[#119](https://github.com/stanimirivanov/perfeng-deploy/issues/119) ·
[#120](https://github.com/stanimirivanov/perfeng-deploy/issues/120)

#### Offline preparation for no-effect admission cases

Before a separately authorized #120 rehearsal, select one disposable
Kubernetes v1.35 target. Record the exact server version, API endpoint, CA
digest, `kube-system` UID, `perf-platform` namespace UID and linked
disposable database enrollment. Bind the record to the approved release
descriptor, preview and request digest, test identities, and the reviewed
`perfeng-checkout-439-migration` policy and **Deny** binding UIDs and versions.
Use the reviewed policy and binding without edits. Target access, grant
changes and a real positive create require separate authorization.
[#120](https://github.com/stanimirivanov/perfeng-deploy/issues/120)

Use a vacant namespace and verify a storage backstop before sending the
ordinary negative CREATEs. A zero `count/jobs.batch` ResourceQuota is a
candidate on Kubernetes v1.35, where ResourceQuota follows validating
admission. Confirm the effective quota and admission order on the selected
target. A quota denial shows the backstop intervened and leaves the policy
case unqualified. Hold if the target cannot provide that protection and
preserve the reviewed policy's decision signal.
[Kubernetes v1.35 admission order](https://github.com/kubernetes/kubernetes/blob/v1.35.0/pkg/kubeapiserver/options/plugins.go) · [Object-count quota](https://v1-35.docs.kubernetes.io/docs/concepts/policy/resource-quotas/#object-count-quota)

Use a recording client for each server case. Send the specified body once to
the `batch/v1` Jobs collection in `perf-platform`, without redirects or
retries. Count Job CREATE requests separately from discovery, access reviews
and readback. Confirm RBAC permits the first four cases to reach admission.
The foreign creator needs a separate temporary Job-create grant confined to
this disposable namespace. Keep the reviewed policy and binding active
throughout.

| Case | Request and expected API decision | Job CREATEs | Persisted Jobs | Pods created | Database effects |
| --- | --- | ---: | ---: | ---: | ---: |
| Reviewed request control | Approved creator, exact preview bytes, server-side `dryRun=All`. RBAC allows and the reviewed policy denies because it requires `request.dryRun == false`. | 1 | 0 | 0 | 0 |
| Foreign creator | Authenticated foreign test creator with namespace Job-create RBAC, exact preview bytes, ordinary CREATE. The reviewed policy denies the username/UID mismatch. | 1 | 0 | 0 | 0 |
| Different actual Job name | Approved creator and ordinary CREATE. Change `metadata.name` in the HTTP body to an unused name outside the reserved prefix and preserve the other request inputs. The match condition still selects this creator and the reviewed policy denies. | 1 | 0 | 0 | 0 |
| Material request change | Approved creator and ordinary CREATE. Preserve the actual reviewed name and annotations and change `spec.backoffLimit` from `0` to `1`. The reviewed policy denies the material spec change. | 1 | 0 | 0 | 0 |
| Old writer after grant withdrawal | Pause the originally approved writer with the exact request before send. Record the withdrawal and effective Job-create denial, including other grants and relevant API replicas. Release the paused request once under the same still-authenticated identity. Expect target RBAC denial. Hold on uncertain timing or in-flight state. | 1 | 0 | 0 | 0 |
| Installed client hold | The installed `handoff migration --submit` path refuses locally. This offline control measures client refusal. | 0 | 0 | 0 | 0 |

Retain the client send count and timestamps, original body digest, HTTP
result and matching `ResponseComplete` audit. Deduplicate stages by audit
ID. Keep the URI and dry-run query, verb, authenticated username/UID,
namespace, stage, authorization decision and reason, response status and
parsed request and response objects where emitted. For the name and spec
cases, check the changed fields in `requestObject`. Early RBAC rejection
can leave that object absent. In that case correlate the audit window,
request and endpoint with the retained client bytes.

- **RBAC denial** has a target audit ID, authorization `forbid` and reason,
  and HTTP 403. Record which grant was withdrawn and the effective denial
  before resuming the old writer. A 401 indicates a credential failure.
- **Policy denial** has target authorization `allow` and a denial status
  identifying the reviewed policy and binding and the migration validation
  message. Preserve the raw status before sanitizing. The binding selects
  `Deny`. A failure annotation from the optional `Audit` action is
  unnecessary. A quota, type-check error or another admission controller's
  decision leaves the intended assertion unresolved.
- **Client refusal** has no Job CREATE send and no matching API audit
  request during the bounded observation window. It supplies no admission
  evidence. The different-name server case must send the changed
  `metadata.name`.
- **Name conflict** has HTTP 409 with reason `AlreadyExists` and an existing
  object UID at the requested name. Stop and record the conflict so an
  existing object cannot distort the counts.

Infrastructure compares before/after Job and Pod lists and watches, and
checks audit completeness across API replicas through controller drain.
Record zero persisted Job CREATEs and zero controller Pod CREATEs for either
actual Job name, including transient objects a final list would miss. A
dry-run response never counts as a persisted Job. The DBA compares baseline
and final PostgreSQL 17 schema and ledger observations and checks complete
migration-login logs over the case window. Require zero committed ledger or
schema changes on the enrolled destination. Unexpected success, incomplete
audit, ambiguous in-flight requests or changed database state keep
qualification open. #120 still requires a separately authorized allowed
CREATE with the genuine recovery evidence.
[Dry-run semantics](https://v1-35.docs.kubernetes.io/docs/reference/using-api/api-concepts/#dry-run) · [Audit event fields](https://v1-35.docs.kubernetes.io/docs/reference/config-api/apiserver-audit.v1/) · [Policy binding actions](https://v1-35.docs.kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/#validation-actions)

#### Replay the migration admission evidence offline

**Status — unverified.** Neither replay contacts a target or authorizes a
send. Use separate private directories for the denial window and the
separately approved positive control. Keep the unredacted capture, owner
approval, endpoint and CA pins, audit stream, watches, access reviews and DBA
logs in private custody. Verify their provenance, clock agreement, coverage
and linkage to the named disposable enrollment before replay. A passing
comparison cannot establish those facts from an owner projection alone.

For each replay, set `PERFENG_MIGRATION120_APPROVAL` to the private JSON
record supplied separately by the approving owners, outside the capture
directory. Verify its reference against the actual joint decision before
using it. File separation cannot authenticate an approval. An embedded
`approval` in the capture is no longer accepted. If the independent record
or original access reviews are missing, leave the case unverified. Never
reconstruct them from the capture or repeat a send to fill a gap.

For the denial window, set `PERFENG_MIGRATION120_EVIDENCE` to the directory
containing the installed `final-preview.json` and `denials.json`. Run
`pytest -q -s tests/preparation/test_migration_guard.py::test_native_migration_denials`.
A skip leaves the check open. Retain the sanitized report with the owner
decision. It includes the preview digest, server version, send and completion
times, body digests, audit IDs, HTTP codes, replica count, pause, withdrawal,
effective denial and drain times, and separate counts. Keep raw
request bodies, usernames and database details out of the report.

Build the private JSON record from the following sources. The
[synthetic capture](../tests/preparation/test_migration_guard.py) illustrates
the shape only. Never use its values or a reconstructed request as evidence.

| Source | Fields and checks |
| --- | --- |
| Independent approval | Include the joint decision `reference`, inclusive `startsAt`, exclusive `expiresAt`, `targetUid`, HTTPS API `endpoint`, `caDigest` (sha256: and 64 lowercase hex digits) and `writer` (username and UID). The first send through completed drain must fit inside the approved window. Verify owners, backstop and database enrollment independently. |
| Operations and Infrastructure | Include the approved `control` (`denials` or `positive`), `previewDigest` (SHA-256 of retained V1 JSON, with `sha256:` prefix), exact `version`, `namespaceUid`, `replicas`, `grantUid` and ordered `guards` (UID as `uid` and `resourceVersion`) in the independent file. Include the approved `foreign` username and UID for denials. |
| Target | Record observed `targetUid`, `endpoint`, `caDigest`, `version`, `namespaceUid`, `replicas`, `grantUid` and, for denials, `foreign`. Save complete policy then binding GETs in `before` and `after`. Stop on replacement, drift or policy warnings. |
| Recording client and API | Keep one `sends` row per actual send with `auditID`, exact UTF-8 `body` string, HTTP `code` and `sentAt`. For denials use `case` values `dry-run`, `foreign`, `name`, `spec`, `withdrawn` in order. Use the bare collection URI except for `?dryRun=All` on the first. Keep every Job CREATE RequestResponse completion in `events`. Match the [v1.35 policy cause](https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/apiserver/pkg/admission/plugin/policy/validating/dispatcher.go#L289-L305) on the four HTTP 422 responses. Require authorization forbid and HTTP 403 on the last. |
| Withdrawal witness | For denials record `paused`, `withdrawn` and `denied` times. After the fourth response and before pausing, retain an allowed review for each approved API replica in `beforeReviews`. After withdrawal and by `denied`, retain a negative review from each of those replicas in `reviews`. Key both sets by replica. Include the authenticated `user` (username and UID), `observedAt`, exact namespace batch/v1 jobs create `resourceAttributes` and access review `status` for each. Check all grants. Never release the writer while a replica is unresolved. |
| Infrastructure and DBA | Record `drained` after controller drain. Use timezone-qualified timestamps throughout. List unresolved requests in `inFlight`, persisted Job UIDs in `jobs`, controller Pod UIDs in `pods` and committed transaction IDs as strings in `effects`. Include transient objects. Mark `auditComplete`, `watchComplete` and `databaseComplete` true only after reconciling all sources above. Any gap, schema drift or uncertain effect requires a hold. |

For the positive control, wait for #117–#119 and separate write approval.
Use a fresh window, its own independent approval file, the independent
#119 enrollment above and the same guard checks. Set
`PERFENG_MIGRATION120_POSITIVE` to the private #21 capture directory for
that run, add `positive.json` in the same format and run
`pytest -q -k test_retained_migration_admission`. Require one ordinary
201 response matching `Job-audit.json`, one original defaulted Job and
owner, one controller Pod and one independently attributed committed
transaction. The positive response alone cannot establish enforcement.
Review the denial evidence alongside it. On uncertainty keep the claim spent,
stop dispatch, withdraw grants and reconcile through drain. Record cleanup
readback and credential revocation. Keep submission, checkout-13 and
production gated pending owner review.

## Rehearse first publication of the checkout policy

The installed `python -m handoff policy-publication` command holds before
any Kubernetes or Storage requests and before any preparation checkpoint.
The Storage write gate and Deploy recovery verdict are pending offline
proposals under [ADR 0004](decisions/0004-standard-substrates.md).
The checkout-only lab runs with a synthetic registration, isolated HTTPS
loopback Storage, fixed disposable credential profiles and a fixture-scoped
Storage approval. The test provisions those prerequisites automatically.
Run it from the Deploy checkout after staging the pinned tools used by the
release handoff workflow. Put the pinned Cosign path in `PERFENG_TEST_COSIGN`.

```sh
uv run --locked --extra publisher pytest -q tests/test_policy_publication.py
```

For a fresh disposable kind target, Storage enrolls the published policy key
and the loopback HTTPS endpoint that forwards to SeaweedFS on that target.
Use a private rehearsal checkout enrollment and the registered
`kind-perfeng-…-disposable` context. Verify the kube-system UID, SeaweedFS
Service and destination of the forward before authorizing it. Keep the same
endpoint and CA available across submission and recovery.

Storage places a mode-0600 JSON file in
`$CHECKOUT_ENROLLMENT/disposable-storage/<kube-system-uid>.json`. Set
`schemaVersion` to 2, `qualification` to `disposable`, `context` and
`targetUid` to their registration values, and `registration` to the absolute
resolved registration path. Set `descriptor` to the verified digest,
`endpoint` to the exact HTTPS loopback URL, `caDigest` to the SHA-256 digest
of the PEM file (with the `sha256:` prefix), and `path` to the selected S3
path including its leading slash and bucket. Use the rehearsal server's
`fixture-writer` and `fixture-reader` identities for `writer` and `reader`.
Keep the enrollment under separate custody from the submitter's attempt
directory. The earlier recorded fixture retains its version-1 approval.

Run the checkout-only publisher from the repository with its publisher
dependencies installed. Preserve the resolved paths and the attempt directory
for recovery.

```sh
python tools/policy_publication_lab.py policy-publication "$NEW_DIRECTORY" "$DESCRIPTOR_DIGEST" \
  --checkout-enrollment "$CHECKOUT_ENROLLMENT" --registration "$TARGET_REGISTRATION" \
  --evidence "$STAGE_EVIDENCE_DIRECTORY" --endpoint "$STORAGE_ENDPOINT" --ca "$STORAGE_CA" \
  --reader "$READER_PROFILE" --attempt "$ATTEMPT" --submit "$WRITER_PROFILE"
```

After an uncertain acknowledgement, start in an empty working directory and
use the absolute script path with the same arguments, replacing
`--submit "$WRITER_PROFILE"` with `--resume`. Recovery requires only the
reader profile and the original reservation. The preparation verdict verifies
the registered cluster UID before storage access.

The producer follows the verified release's mounted Control Plane registry to
select the `checkout-api` PerformancePolicy. It preserves the original UTF-8
bytes and derives the object key from the released policy name and version.
The current reviewed checkout provides 498 bytes at
`perfeng-artifacts/policies/checkout-api/1.0.0/performance-policy.json` with
SHA-256 `e64925fbc0c95880be672687c123a182917d129bc472edff07cac3e1f699abf1`.

The fixture's private Storage approval binds the retained registration and
release descriptor to the target UID, endpoint, CA, object key and two
synthetic principals. The independent reader must return native S3
`NoSuchKey` before submission. The attempt reserves its slot beside the
retained registration, records the expected bytes and preparation evidence,
and can send one conditional `PutObject` with `If-None-Match: *`. An
interruption during preparation leaves the reservation held. A different
output directory cannot create another attempt for the fixture.

After an unresolved write, a fresh process uses the same registered fixture
scope and retained output. The writer profile can be removed. Recovery
rechecks the release and preparation evidence and performs a restricted GET.
An exact complete read with the expected range, size and digest records the
lab checkpoint. A definite absence is recorded separately and still holds,
as do conflicting, unreadable or uncertain results. Storage owns resolution
of the held attempt. The fixture reservation applies within the disposable
workspace.

The lab retains the credential-free `request.json`, `expected.json`,
`stage.json`, and native absence status and code in `absence.json`. An
acknowledged PUT adds `put-response.json` with the native status, response
body digest and any validated ETag, request ID or version ID. Recovery can add
`recovery-absence.json` or retain exact `policy.json` bytes and
`checkpoint.json` with the observed range, size and digest. The enrolled
target receipt and [#70 preparation checkpoint][policy-preparation] remain
gated by Storage's credential decision, stage evidence and ready storage.
#71 owns the Run. Storage must resolve the published SeaweedFS
bucket-authorization advisory before live qualification.
[Credential qualification][policy-credentials] · [Storage advisory][policy-advisory]

The optional pinned-image rehearsal traces the policy producer's output to
the original packaged reporting init against one isolated SeaweedFS with
synthetic grants. It requires the Packaging checkout to contain commit
`5a57925f573977500c7ff9c21c51f921efdf325d`, both images in the local Docker
cache, the pinned Cosign path used above and access to a disposable Docker
daemon.

```sh
PERFENG_POLICY_REPORTING_BUNDLE="$PERFENG_SOURCES/perfeng-k8s" \
  uv run --locked --extra publisher pytest -q tests/test_policy_publication_reporting.py
```

The reporting Job uses `perfeng-s3-uploader-auth` in `perf-generators`.
The rehearsal first denies a reporting write to the vacant baseline key and
a writer request to a different key. The checkout-only producer selects the
498 pinned policy bytes from the approved synthetic OCI graph and writes them
to SeaweedFS through a loopback TLS bridge and its private Unix socket. The
bridge drops the successful PUT response. A fresh process without the writer
profile recovers with a single ranged GET. The original reporting init then
stages and verifies those same bytes. Companion controls prove that another
conditional PUT cannot replace the object and that the reporting principal
can write under `runs/`. Storage and Operations own the enrolled reporting
grant and target evidence.

[policy-preparation]: https://github.com/stanimirivanov/perfeng-deploy/issues/70
[policy-credentials]: https://github.com/stanimirivanov/perfeng-deploy/issues/8
[policy-advisory]: https://github.com/seaweedfs/seaweedfs/security/advisories/GHSA-8rrx-349w-6396

## Verify the inputs for one checkout stage

Use the approved anonymous installer's retained directory, the completed
Infrastructure registration, and the active checkout enrollment. The
read-only installer needs the enrolled CA, the observer kubeconfig, kubectl,
curl, trusted UTC time and the locked handoff publisher extra. Install the
extra with `uv sync --locked --no-dev --extra publisher` in the Deploy
checkout. Infrastructure supplies an observer credential with named GET
access to the relevant objects and the `kube-system` Namespace. Keep the writer credentials separate.

```sh
python -m handoff verify-stage "$NEW_DIRECTORY" "$DESCRIPTOR_DIGEST" \
  --checkout-enrollment "$CHECKOUT_ENROLLMENT" --registration "$TARGET_REGISTRATION" \
  --stage foundations --evidence "$STAGE_EVIDENCE_DIRECTORY"
```

The report reproduces the worklist from the approved release and shows each
requirement, its role, procedure and consumers. It includes controller
readiness rows. `future` rows require no target read. `optional-absent` means
all currently due consumers of that row allow absence. Earlier obligations
remain due. Later consumers of the same object add their released requirements
when their stage becomes due. A blocked row includes remediation, sets
`eligible` to false and causes exit 1. A failure to establish the release or
target can refuse before emitting a report.

For the installed checkout run `perfeng-install preflight "$CHECKOUT_SESSION" --stage "$INPUT_STAGE"`.
Use the reviewed stage from the release, for example `foundations`. Keep the
scoped observer registered at `workloads/registration.json` in the same applied
session as the original root. This command checks the retained approval, enrolled
target and stage observer. It reports the same verdict plus a `refresh` list of
requirement digests. Only those present, stable, due objects lack current evidence.
Use `$CHECKOUT_SESSION/enrollment` and `$CHECKOUT_SESSION/evidence` for the
enrollment and evidence directories below. Preserve the existing files for other
rows. Regenerate no credential on a missing object or an ambiguous write. For
earlier releases, unmarked external rows remain owner-supplied.

For each digest in `refresh`, give the named owner the row, its
`evidenceScope` and the three expected registered claims in `evidenceJWT`.
Operations enrolls one ES256 public JWK for the authorized issuer in the
independently controlled `$CHECKOUT_ENROLLMENT/stage-owner-jwks.json` JWK Set.
Use the report's `evidenceJWT.iss` as the key's `kid`. That issuer identifies
the registered target and exact released role. For a joint role, Operations
enrolls the key authorized to attest for that joint role. Remove or replace
withdrawn keys in that enrollment before verification.

The owner checks the released procedure privately, including the due
consumers' key coverage, any whole-object contract and the named controller
readiness condition where applicable. Compare the observed UID and
resourceVersion with `evidenceScope` before issuing evidence. Use the
report's `iss`, `aud` and `sub` directly. The subject is the RFC 6920 SHA-256
URI for the release-derived scope, including the selected stage, due
consumers and observed object version. Set JWT `iat` to the private check's
time and `exp` to the time through which the owner can vouch for the check,
including any independently changing readiness conditions. Both use Unix
seconds in UTC. For example, with the enrolled owner key and Smallstep:

```sh
step crypto jwt sign --alg ES256 --key "$OWNER_KEY" \
  --header 'typ=perfeng-stage-evidence+jwt' \
  --iss "$EVIDENCE_ISSUER" --aud "$EVIDENCE_AUDIENCE" --sub "$EVIDENCE_SUBJECT" \
  --iat "$OWNER_CHECKED_AT" --exp "$OWNER_VALID_UNTIL" </dev/null > "$EVIDENCE_JWT"
```

Name the token with the hexadecimal part of `requirementDigest` followed by
`.jwt` and supply it in the stage evidence directory. Keep private values
in the owner's delivery channel. The verifier uses named
PartialObjectMetadata GETs for Secrets and ConfigMaps and checks the JWS
signature and registered JWT claims against the independent enrollment.
An expired token or a token for a replaced object, changed resourceVersion,
different stage or different release fails. Rechecking an unchanged version
within the signed validity is permitted. A named GET establishes presence and
object version. An authenticated owner JWT attests that the owner's private
checks passed for that exact scope. The token grants no write authority.

For NEW-01, the selected SeaweedFS server input is currently the
`perf-platform` Secret `perfeng-s3-server-auth-v3`, with key `s3.json`.
Follow the release-derived row if the selected revision changes those names.
A missing object or missing owner evidence blocks foundation sync. Repeat the
verifier after the authorized owner has supplied the corrected input and fresh
evidence. The verifier performs zero target writes.

The verdict is point-in-time input to the protected dispatch route tracked in
[#83](https://github.com/stanimirivanov/perfeng-deploy/issues/83). That route
must recompute the verdict immediately before dispatch under separate sync
authority, alongside the expected root and graph ownership checks. Keep
production gated pending that integration and the fresh-target NEW-01
qualification under [#70](https://github.com/stanimirivanov/perfeng-deploy/issues/70).

### Deliver the two PostgreSQL foundation Secrets

Database uses a separately authorized private delivery session. The installer remains a metadata-only observer. Use the existing DBA login password and the certificate, matching private key and independently trusted CA supplied for the PostgreSQL service. The local development bootstrap generates credentials for a different installation. Creating a replacement password does not change PostgreSQL's stored login.

Start each invocation with the maintained `verify-stage` command above for `foundations`. Take the namespace, names and expected keys from the two due `Secret` rows owned by `Database` and consumed by the PostgreSQL StatefulSet. Check the report's descriptor and target UID against the authorization and the writer's registered endpoint, CA, context and live kube-system UID. Use the pinned private writer kubeconfig throughout. Keep files, receipts and evidence in owner-only storage. Disable shell tracing. The certificate must have the service DNS SAN, server-auth usage, validity and a chain to the enrolled CA. The password file contains the exact authorized bytes for the whole-object mount, with only the `password` key.

| Observed state for one row | Database action |
| --- | --- |
| Verified | Reuse that UID and resourceVersion. Zero writes. |
| Present, missing or rejected evidence | Hold the row. Reconcile ownership, version and private material before issuing new evidence. A matching name is insufficient. |
| Absent, first delivery specifically authorized | Execute the corresponding create below once. Verify and attest it before advancing to the next row. |
| Previous create outcome unknown, including timeout or conflict | Run the observer first. Recover only with independent owner/attempt evidence for the original UID. An absent row or uncertain attribution requires Database resolution before any new create. |

Use the [installed Database actions](installer-runbook.md#database--deliver-postgresql-inputs)
in order. The immutable named creates require an enrolled db-writer account,
an observed absent row and a private receipt reserved exclusively before send.
Treat any empty receipt as an unresolved attempt. The receipt only protects
the retained session. Never move to another directory to authorize a retry.
Require admission to restrict creates to the two Database names and preserve
the metadata-only audit. Keep Storage delivery and sync held separately.

After each create, run `verify-stage` again. Compare the observed UID and resourceVersion to the private create receipt and validate the target, role, key coverage and consumer privately. Issue the row's ES256 owner JWT using the procedure above. On restart, re-run the verifier from a fresh shell: a verified row is complete even if the other row is still missing. A replaced UID or changed resourceVersion invalidates the old attestation. Keep foundation sync held while *any* due row, including the SeaweedFS server input, is blocked.

**Disposable qualification.** Run `tests/checkout_rehearsals/test_postgres_foundations_live.py` against a fresh single-node local kind v1.35 target named `perfeng-pg20-disposable`. Reuse the root-sync kind configuration and Metadata audit policy with Secret writes included. Use a private lab directory for the audit mount and `admin.kubeconfig`; set `PERFENG_POSTGRES_LAB` to it. Supply the same retained-release variables (`PERFENG_ROOT_SYNC_RELEASE`, `PERFENG_ROOT_SYNC_DESCRIPTOR`, `PERFENG_ROOT_SYNC_BUNDLE`, `PERFENG_ROOT_SYNC_TRUSTED_ROOT`) and pinned `PERFENG_TEST_COSIGN` used for the disposable root-sync rehearsal. The test creates a fresh namespace, writer, observer, synthetic certificate and password. It requires the Database admission policy to reject a server-side dry run for the Storage name, checks signed evidence and counts Secret writes in the API audit. The integrated foundation rehearsal also checks the PostgreSQL serving leaf, service SAN and trusted CA through a loopback port forward. Destroy only the dedicated lab cluster after readback.

## Storage credential delivery

**Held.** The [T2 comparison][t2-decision] recommends qualifying private,
versioned SOPS/age delivery next. Reject the former SeaweedFS 4.45 image. Verify the
rendered StatefulSet against the exact 4.58 digest in the [T2 decision][t2-decision]. Storage and Operations still need to approve the selected
production pin, target, writer, and fixed-descriptor rotation and emergency
revocation procedures. Record approval and rehearsal evidence for each step
before marking it rehearsed. The local exercise below supplies separate
disposable consumer evidence.

1. Authenticate and retain the exact [#12 release][t2-release]. Use its generated
   handoff for input names, keys, owners and delivery deadlines. Bind the release
   descriptor to the enrolled API, CA, target UID, namespace ownership, approved
   writer, Storage and Operations approvals, and maintenance window. Confirm
   independent recovery authority and service probes. Stop for stale or missing
   evidence, for V1 enrollment, or while Storage's review of the production S3
   authorization pin is pending.
2. Before any T2 mutation, link the independent [#13 guard qualification][t2-guard]
   for that pinned target and authenticated release. It must exercise both a
   valid synthetic input row with its current owner evidence and a missing row
   that blocks foundation sync. Verify denial of direct Argo sync and Kubernetes
   Application writes by ordinary installer and V1 principals. The valid case
   needs separate create and sync approvals and only the permitted ordered
   effect. A bypass or missing-row mutation holds T2. Keep the guard evidence
   distinct from #13's remaining native-effect and rollback sign-off. Retain the
   approved [#18 writer][t2-writer], the merged [#19 route and storage adapters][t2-delivery],
   passing [#20 all-row evidence][t2-stage] for the candidate, and passing
   [#83 protected sync][t2-sync] and [#21 native Job][t2-job] revisions and receipts.
3. Follow [root activation](#root-activation-and-foundation-sync) through guarded
   create and separately approved root sync. Verify namespace enrollment with
   foundation sync held. One authorized operator checks the approved private
   source, its trust and both enrolled age recipients. Confirm independent recovery access. Authenticate Storage's exact
   target and version binding before private retrieval and decryption. Validate the package version, scope and required keys
   against the generated handoff. Stop for changed trust, denied source access,
   missing keys, or a foreign or ambiguous destination object. Retain value-free
   evidence of the authority, package version, and target and requirement
   identities.
4. Deliver the approved synthetic package through the #19 route by each row's
   deadline. Independently confirm the expected destination, UID, resourceVersion,
   and owner confirmation for that object version. Exercise a lost acknowledgement
   after a successful submission. From a fresh session, observe the original
   attempt and match its independent evidence before continuing. Hold for explicit
   owner resolution if any evidence is missing, foreign, or mismatched. Preserve
   the original effect and avoid duplicate delivery or implicit rotation.
5. After successfully delivering an approved synthetic input, change only its
   package reference to an out-of-scope entry while keeping the operator grant,
   enrolled endpoint and destination fixed. Require denial by the private source. With a separately supplied
   foreign ciphertext require decryption failure for the enrolled recipient.
   Verify private distribution access separately.
   Independently re-read the destination Secret and have its owner confirm the same
   UID, resourceVersion and input version. An unexpected source success or
   destination change holds foundation sync. Restore the authorized reference after
   recording the result.
6. Require the current #20 verdict before the protected foundation sync. Wait for
   the pinned StatefulSet to become Ready and verify its Service. Submit the
   retained bucket Job through #21 and verify completion and bucket existence.
   Publish the exact selected baseline through the approved [#84 path][t2-policy]
   and stage those bytes through the original reporting init. Verify that the
   same reader is denied an otherwise valid write. Independently re-read the
   original and compare exact bytes. Retain only the non-secret target and object
   identities, scopes, version identifiers, native results, policy size and SHA-256.
7. Require explicit approval for both credential versions and a rotation
   procedure that preserves the descriptor. Interrupt the synthetic cutover after the
   server accepts the replacement and before every client switches. From a new
   session, use value-free evidence and the service probes to identify which
   versions work and resume with the approved client versions. Verify a replacement
   writer write, current reader exact-byte read and write denial, and retired
   reader rejection. Verify a paused superseded writer is denied and drain or
   resolve any of its accepted writes. Measure the interval from authorized
   revocation to both retired reader rejection and current reader exact-byte success
   on the same Service and object. The limit is 15 minutes. Record restarts and downtime
   separately. Stop for an ambiguous result, failed current read or expired approval.
8. After successful synthetic delivery, have the provider owner interrupt
   delivery during the approved exercise. Verify the destination inputs remain
   unchanged. Exercise the approved expiry and revocation rules for continued use
   and observe that fresh activation or rotation stops when current authorization
   is unavailable. Revoke a synthetic credential during the outage via the
   independent emergency route. Require the same 15-minute retired reader and
   current exact-byte read evidence at the Service, and record downtime
   separately. Resume only after the provider returns and the operator rechecks
   endpoint trust, current package grant and version, destination evidence and
   approval. Hold uncertain effects for owner resolution.
9. Before rollback, verify the previous supported release accepts the current
   authorized credential, including names, keys, format and grants. Stop before
   mutation if compatibility is missing. Exercise declaration removal or pruning
   with a running Job or supported release and verify the referenced credential
   remains available subject to its grant. Storage and Operations approve cleanup
   or a legacy authority transfer after Deploy checks supported releases and
   remaining use. Emergency revocation takes priority.

### Exercise the pinned consumers locally

Use a verified retained build with the reviewed SeaweedFS 4.58 pin
and matching members from the [storage qualification][t2-decision]. Set
`PERFENG_STORAGE_BOOTSTRAP_RELEASE` to that directory and
`PERFENG_STORAGE_BOOTSTRAP_DIGEST` to its independently verified descriptor
digest. Set `PERFENG_POLICY_REPORTING_BUNDLE` to the Packaging Git checkout
containing `5a57925f573977500c7ff9c21c51f921efdf325d` and set
`PERFENG_TEST_COSIGN` to the pinned Cosign path. Use a disposable Docker daemon
on Linux with the exact SeaweedFS, HAProxy and AWS CLI images in its cache.
The test starts network-isolated containers with synthetic data.

Set `PERFENG_STORAGE_DELIVERY` to `sops`. Use age and age-keygen 1.4.0.
Set `PERFENG_TEST_SOPS` to SOPS 3.13.3 Linux amd64 executable
SHA-256 `e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b`.
For the credential rollback control, also export PERFENG_STORAGE_PRIOR_RELEASE
and PERFENG_STORAGE_PRIOR_DIGEST for a distinct verified 4.58 build
with the same consumers (for example Deploy `eacdb37`). Never downgrade
to 4.45. Both values must be present together. A different Storage layout
or pinned consumer stops the test before service startup. The prior server
uses the retained volume and replacement configuration. Verify the prior
bucket script and reporting read with the current grants and require the old
reader to remain rejected. The JUnit result must include
`compatible_prior_descriptor` for this claim.

Leaving delivery unset runs only the direct consumer control. Never supply
real credentials or an enrolled destination.

By default the command creates a writable JUnit report under `${TMPDIR:-/tmp}`.
Set `REHEARSAL_REPORT` to a writable file path if you need a specific location.

```sh
export PERFENG_STORAGE_DELIVERY PERFENG_TEST_SOPS
export PERFENG_STORAGE_BOOTSTRAP_RELEASE PERFENG_STORAGE_BOOTSTRAP_DIGEST
export PERFENG_POLICY_REPORTING_BUNDLE PERFENG_TEST_COSIGN
REHEARSAL_REPORT=${REHEARSAL_REPORT:-$(mktemp "${TMPDIR:-/tmp}/perfeng-t2.XXXXXX.xml")}
printf 'JUnit report %s\n' "$REHEARSAL_REPORT"
uv run --locked --extra publisher pytest -q -o junit_family=xunit1 \
  --junitxml="$REHEARSAL_REPORT" tests/test_storage_credentials.py
```

Confirm the test passed and the JUnit report includes both descriptor digests
and the selected method. For SOPS check the signed delivery, one recorded
initial create and zero replayed creates. Use the same pinned binary with
`pytest -q tests/storage` to check substituted packages, expired authority and
incompatible layouts separately. Compare setup, retrieval, denial, retry, independent
restore, TCP readiness, exact read and retired-reader timing separately. The fixture verifies the retained descriptor
and pinned manifest members before starting a container. The native bucket
script uses the retained Service name mapped to the fixture's loopback proxy.
A separately built synthetic OCI release supplies the selected policy bytes
to #84's checkout-only publisher. See the [disposable evidence][t2-evidence]
for the exact checks and remaining target work.

[t2-decision]: decisions/0005-storage-credential-delivery.md
[t2-evidence]: decisions/0005-storage-credential-delivery.md#disposable-evidence
[t2-release]: https://github.com/stanimirivanov/perfeng-deploy/issues/12
[t2-guard]: https://github.com/stanimirivanov/perfeng-deploy/issues/13
[t2-writer]: https://github.com/stanimirivanov/perfeng-deploy/issues/18
[t2-delivery]: https://github.com/stanimirivanov/perfeng-deploy/issues/19
[t2-stage]: https://github.com/stanimirivanov/perfeng-deploy/issues/20
[t2-job]: https://github.com/stanimirivanov/perfeng-deploy/issues/21
[t2-sync]: https://github.com/stanimirivanov/perfeng-deploy/issues/83
[t2-policy]: https://github.com/stanimirivanov/perfeng-deploy/issues/84
[t2-policy-evidence]: https://github.com/stanimirivanov/perfeng-deploy/pull/128

## Rehearse Operations promotion with the synthetic release

The live steps below are historical and held. For the offline administrative procedure use the [retained reader](acquisition-reader.md#administrative-read-before-approval).

On protected Deploy main, select **Qualify private GHCR retention → bootstrap-argo** once if the candidate Argo package is absent. This publishes a disposable text marker. Confirm both candidate packages are private, Deploy has Write there, and Operations has Read. Confirm the two retained packages are private, Operations can write there, and Deploy can only read them. Keep `PERFENG_GHCR_PUBLICATION_QUALIFIED` closed.

Run **Stage synthetic promotion candidate** on protected main with no inputs. The workflow packs a ConfigMap-only graph, stages the workload and enrollment in the candidate Argo package, and stages the installer and its signed provenance in the candidate release package. To reproduce D offline, use the protected publisher’s pinned CPython and locked dependencies with Git on `PATH`. From a Deploy checkout that contains `cf701902739661e490c2efe1b491f17b0e0cd1a5`, run `uv run --locked --extra publisher python qualification/candidate.py "$NEW_LAYOUT"`. Supply one path to a new layout directory. The checkout command forwards its arguments and the local `qualification/input.json` fixture to the installed `qualification` package. Before packing, it requires a regular file at that path and checks its SHA-256 and exact bytes against the regular blob tracked at the historical commit. A newer checkout can reproduce D with a byte-identical local copy and the historical objects available locally, regardless of the current Git index. A shallow checkout can lack those objects. The command refuses and leaves the output absent in that case. The protected build compares the emitted descriptor to the exact reviewed digest before creating the unsigned provenance statement. Compare D with the reviewed Operations enrollment. Record both immutable digest references and the successful run. Operations promotes those exact four manifests and their blobs using the enrolled retained destinations. The references inside the release already name the retained destinations, allowing the installer to reproduce D after copying.

For the offline pre-approval check, follow the [administrative retained read](acquisition-reader.md#administrative-read-before-approval). Use only the recovered retained release and Argo records. Preserve the result for Operations #13 and Infrastructure #226. Stop there. The separate encrypted acquisition requires an approved descriptor. Keep both promotion routes frozen.

For the first promoted synthetic release, dispatch **Qualify private GHCR retention → retained-probe** on protected Deploy main. The job uses the disposable bootstrap versions from Operations run 48032306409 for mutation attempts in each retained package. For a retained DELETE, accept HTTP 403 or 404 only when the publisher first verifies the exact version ID, canonical URL, digest and sole disposable tag, and the independent package reader subsequently resolves the original tag and hashes the fetched manifest bytes to that digest. A missing precheck or readback leaves the denial unverified. Review all six results and the independent readback of the four promoted manifests before recording a pass in Infrastructure #226. An allowed or inconclusive operation requires Operations review before retry.

For the matched DELETE control under Infrastructure #226, dispatch **Ordinary publisher matched DELETE control** on protected Deploy main after Operations grants temporary package Read on the private disposable control. Record the publisher GET/DELETE/GET request IDs and give the successful run ID to Operations for the Admin leg on the same version.

### Request a signature for the reviewed checkout

**Hold signing.** The #180 review has no new Operations disposition. The
existing #78 exception requires review on a pin change or before another
release and expires after 9 January 2027 UTC. The workflow checks the date
again immediately before signing. Neither merging this change nor modifying
the date renews the exception. Operations must record the decision, scope,
conditions and next review or retirement date in #180 before use. If the
decision is missing or overdue, keep signing paused. Leave checkout-13 and
production gated.

The [checkout signing policy](../qualification/checkout-signing/policy.json)
has two groups. For each release Deploy proposes the source Git commit and
the exact descriptor and statement SHA-256 values. Operations reviews trust
settings separately, including the workflow identity, Environment and reviewer
IDs, package namespace, builder blob, service reference, recipient fingerprint
and deadline. Preserve the two-file Operations checksum manifest at the
service reference. Changing the release does not rotate those authorities.

Operations must independently inspect the exact protected main commit,
including the workflow, actions, policy and protection settings. The proposed
trust anchor is the full lowercase Git commit ID in the checkout-signing
Environment secret `CHECKOUT_SIGNING_REVISION`. It identifies the reviewed
workflow tree, independently of the older source being reproduced. Never set
it from candidate output, a dispatch input or a repository fallback. Keep
control of that setting separate from candidate authors. No anchor was
provisioned by this change. Without it the signer stops before local actions.
A new main commit needs fresh review and its own anchor, even for unchanged
release bytes. Withhold approval if the workflow could omit the check or
if independent custody cannot be established. Code in a candidate cannot
enforce the integrity of its own reviewer or of a replacement workflow.

For the #70 checkout with the Console login fix, compare the selected source and descriptor with
[protected reproduction run 49604570962](https://github.com/stanimirivanov/perfeng-deploy/actions/runs/49604570962).
The run retained no statement artifact. Rebuild the unsigned statement with the
selected commit's builder and package selection, then compare both files with
the release fields in the signing policy.
Operations reviews this release and statement before authorizing a signing run.
The installer descriptor binds both Argo graphs through its config.

Before any authorized dispatch, verify the separate `checkout-signing` GitHub Environment
for protected branches, with the single Operations account `stanimirivanov`
(user ID 9111727) as required reviewer. Disable administrator bypass and allow
the sole operator to review their own dispatch. The workflow checks these
settings before scheduling the job and reads back the approval on that run.
The 17 December 2026 readback showed Environment ID 30159790588, one
required User reviewer, protected branches, no administrator bypass and
`prevent_self_review=false`. This is solo authorization. The dispatcher
can approve their own run. It supplies neither an independent second review
nor installer acceptance. Requalify the pause and release before use.

On protected main select **Publish release candidate**, enable **sign_only**
alone, and inspect the prepare-signing summary before approving the pending
deployment. Match the signing-workflow merge SHA to the reviewed PR, the
source SHA and both hashes to the disclosure decision, and the service and
trust hashes to the [protected signing reference][checkout-signing-pins].
Both jobs read the checksum list from the fixed Git commit and compare it with
the adjacent list and the two hashes generated from staged files. They refuse a
missing reference or any difference. The prepare summary, signer and offline
proof check each use their job's verified copies. Check the workflow and action
at the exact candidate SHA as part of Environment review, especially any edit
to reference selection or verification. The recorded reference describes the
historical run. A new Environment decision covers its own run and attempt only.
Approval authorizes one public Sigstore entry with GitHub workflow identity,
Fulcio at `fulcio.sigstore.dev`, Rekor at `rekor.sigstore.dev` and TSA at
`timestamp.sigstore.dev`. A changed workflow or service requires review.

After signing, record the signing run and attempt, merge SHA, bundle SHA-256,
log ID and entry index, and encrypted artifact ID. Take the artifact into
Operations custody before its seven-day expiry. Verify its recovered plaintext
against that bundle hash and the same offline proof checks. A failed
verification, failed upload or lost acknowledgement may follow a public log
write. Check the original run summary, artifact and custody first. Resume with
that verified bundle if available. If it cannot be recovered, stop for an
explicit duplicate-signature decision linking both attempts. Rerunning the
original run cannot sign again. Starting a new run requires fresh approval.

Public promotion, cold Argo readback and installation each retain their own
acceptance boundaries. Signing creates no installation approval and does not
renew the 24-hour offline policy.

### Rotate the checkout Sigstore trust inputs

The current signing reference is `6ae3823617b5a160a23ad2acfd7f5e20d5f98fd8`.
The protected prepare job displayed both file hashes before Operations released
attempt 1 of run `48349088067`. Operations recovered the proof and verified it
offline at that workflow SHA. This records historical approval and custody for
that one run. [Reviewed input pins][checkout-signing-pins] ·
[Prepare job](https://github.com/stanimirivanov/perfeng-deploy/actions/runs/48349088067/job/148464298933) ·
[Operations custody record](https://github.com/stanimirivanov/perfeng-deploy/issues/68#issuecomment-7558635011)

1. Operations retrieves the proposed trusted root and the signing configuration
   for pinned Cosign from the Sigstore public-good TUF repository in an isolated
   working directory. Use a verified client initialized from an independently
   trusted TUF root and require valid signed metadata and target hashes. Record
   target names, metadata versions, timestamps and exact downloaded SHA-256
   values. Review service URLs and API versions in the signing configuration
   as well as Fulcio chains, CT and Rekor log IDs, TSA chains and all validity
   intervals in the verification root. The root and signing configuration have
   different roles. Reconcile any local endpoint selection with the upstream
   metadata and submit that exact file for approval. [Sigstore TUF repository](https://github.com/sigstore/root-signing) ·
   [Cosign trust and service configuration](https://docs.sigstore.dev/cosign/system_config/custom_components/)
2. Before approving the reference, use pinned Cosign offline with the exact
   recorded issuers, identities and retained bundles. Check the current and
   every supported rollback release against the proposed root. Reconcile
   which authorities each proof needs and keep historical entries and their
   original validity bounds. If Operations deliberately authorizes separate
   roots for different enrollments, archive each exact root and bind its digest
   in the selecting Operations policy. A copied release must still pass the
   current policy's key, freshness, signer and withdrawal checks. Use the
   [read-only public checkout acceptance](#accept-the-exact-public-checkout-without-a-target)
   for the exact release and its current Operations enrollment. Existing private
   and synthetic enrollments use their own roots. Verify each supported
   enrollment independently.
3. Keep signing paused during cutover. Operations records the approved input
   hashes, intended services and historical replay results. Land the approved
   files and checksum list at their expected paths in a separate protected
   branch or tag first. Record the exact commit SHA, and keep it reachable from
   a ref that both signing jobs fetch. Verify the SHA and hashes from a clean
   full checkout with the same fetch scope as those jobs. Keep the candidate
   paths on main paired with their current reference until the cutover change.
4. In one reviewed change on main, Deploy updates both input files and their
   checksum list, the policy service revision and the
   corresponding conformance reference, inventory and procedure links. A
   rotation that selects another Rekor log also requires review of the
   workflow's explicit offline log ID check. Verify the ordinary Release
   handoff and both signing job checks at the cutover commit. Confirm each
   environment receives the intended policy-bound root before use. Match the
   new workflow SHA and input reference to their owner records before any
   separate Environment approval. Gate opening, publication and target
   activation require their existing approvals.
5. If any intake, replay, policy or readback check fails, withhold signing and
   cutover. Operations may approve restoring the previous reviewed reference,
   service pair and complete trust root if those authorities are still permitted.
   For installers, enroll the approved root and distribute a current signed
   policy that binds it at the authorized policy version floor. Keep the
   original bundles, approval membership, exact roots and public verification
   material available for retained and rollback verification. A revoked root
   or signer requires an Operations decision instead of restoring old policy.

The approved checkout and historical conformance fixture have been replayed
offline with Cosign 3.0.2 and socket creation denied. The indices below are in
the order stored in the [approved root][checkout-signing-root].

| Retained case | Required verification authorities observed |
| --- | --- |
| [Exact public checkout](https://github.com/stanimirivanov/perfeng-deploy/issues/68#issuecomment-7566776385) | `certificateAuthorities[1]` (Fulcio from 2022-04-13), `ctlogs[1]` (CT from 2022-10-20) and `tlogs[0]` (Rekor from 2021-01-12, no end date recorded). The RFC 3161 timestamp additionally verifies under `timestampAuthorities[0]` when signed timestamps are required. |
| [Historical 2024 GitHub CLI attestation](../tests/fixtures/checkout-signing/README.md) | The same Fulcio, CT and Rekor entries. This bundle has no RFC 3161 timestamp. |
| [Synthetic private verification fixture](../tests/fixtures/operations-provenance/README.md) | Its separately enrolled root supplies its own Fulcio, CT and Rekor entries. The public checkout root refuses this proof, and its synthetic root refuses each public proof. |

Removing any required entry from a scratch copy caused the corresponding
verification to fail. The two public cases still passed default verification
when tested without the expired Fulcio and CT entries and without the alternate
Rekor entry. Those checks cover only these bundles. Preserve all authorities
in the approved root until Operations authorizes a supported-history change.

Generate `pins.sha256` with `sha256sum -- signing-config.json trusted-root.json`
in the input directory. Both lines must match the generated output byte for
byte, including filename order. Cosign's binary checksum and the signing
summary also use bare hex. An OCI descriptor or digest argument uses
`sha256:<hex>`, a full reference uses `<registry>/<package>@sha256:<hex>`, and
the Operations policy's `trustedRootDigest` uses `sha256:<hex>`. The in-toto
subject map stores the algorithm as the key and bare hex as its value.

[checkout-signing-pins]: https://github.com/stanimirivanov/perfeng-deploy/blob/6ae3823617b5a160a23ad2acfd7f5e20d5f98fd8/qualification/checkout-signing/pins.sha256
[checkout-signing-root]: https://github.com/stanimirivanov/perfeng-deploy/blob/6ae3823617b5a160a23ad2acfd7f5e20d5f98fd8/qualification/checkout-signing/trusted-root.json

## Acquire the approved public checkout

Use a separate Operations enrollment for the public checkout. Its package is
`ghcr.io/stanimirivanov/perfeng-deploy/releases`. The current signed policy
must authorize the checkout publish workflow and its issuer, and select the
Git commit containing the signed approval for the exact descriptor and proof
manifest. Install the pinned Cosign and trusted root as for offline verification.

```sh
python -m handoff acquire-approved "$CHECKOUT_ENROLLMENT" "$DESCRIPTOR_DIGEST" "$NEW_DIRECTORY" --anonymous
```

The installer fetches the two reviewed public packages directly, verifies the
release inventory and signed provenance, and resolves Operations approval again
before returning a receipt. The new directory contains the verified OCI layout,
receipt and policy and approval evidence. A failed verification discards staging.
The private acquisition procedure continues to use its own enrollment and age identity.

### Accept the exact public checkout without a target

Deploy accepts the public checkout through `resolve-approval` and
`acquire-approved --anonymous`. Use the descriptor and detached OCI proof
manifest references from the [reviewed public release record](https://github.com/stanimirivanov/perfeng-deploy/issues/68#issuecomment-7566776385).
Operations supplies the independently enrolled public trust, current signed
policy and policy-selected approval Git objects. Use trusted UTC time, the
locked publisher extra, Git, jq and pinned Cosign 3.0.2. The CLI needs no cluster
registration, writer credential, Operations private key or registry login.

```sh
RELEASE_PACKAGE=ghcr.io/stanimirivanov/perfeng-deploy/releases
DESCRIPTOR_DIGEST=sha256:ebf9d514baea58e4ff5f0d28ca627d3bedebc07a06bf9a751f78e6912ac4a518
DESCRIPTOR_REF="$RELEASE_PACKAGE@$DESCRIPTOR_DIGEST"
BUNDLE_REF="$RELEASE_PACKAGE@sha256:63ae47b3bbace37a8214085bb4121cea013d6cde1bb8d63e3669f7634d29f759"
WORK=$(mktemp -d)
RETAINED_CHECKOUT="$WORK/verified"
(
  set -eu
  : "${WORK:?could not create the acceptance directory}"
  python -m handoff resolve-approval "$CHECKOUT_ENROLLMENT" "$DESCRIPTOR_DIGEST" \
    > "$WORK/approval-references.json"
  jq -e --arg d "$DESCRIPTOR_REF" --arg b "$BUNDLE_REF" \
    '.descriptor == $d and .bundle == $b' "$WORK/approval-references.json"
  python -m handoff acquire-approved "$CHECKOUT_ENROLLMENT" "$DESCRIPTOR_DIGEST" \
    "$RETAINED_CHECKOUT" --anonymous > "$WORK/verified-references.json"
  cmp "$WORK/approval-references.json" "$WORK/verified-references.json"
  cmp "$WORK/verified-references.json" "$RETAINED_CHECKOUT/receipt.json"
  printf '%s\n' "$RETAINED_CHECKOUT"
)
```

Record the selected references, verifying revision, UTC verification time,
policy version, expiry and selected Git commit with the retained result. The
CLI fetches public content by digest, checks the OCI proof subject and verifies
the signed SLSA statement offline against the enrolled trusted root, publisher
workflow identity and OIDC issuer. It also checks the independently enrolled
Operations signature, policy freshness and revocations, exact approval and
Git membership. It rechecks current approval before making the verified local
directory available. Keep those results distinct from any disposable approval
or later target decision. If current policy, independently enrolled trust or
usable Git evidence is unavailable, record which acceptance remains pending
and ask Operations for the missing public inputs.

### Qualify admission before root activation

Infrastructure enrolls the root-only AppProject on the dedicated checkout target.
Operations supplies its observed UID to the existing approved `preview-root`
command using `--hold-project-uid UID` and `--checkout-enrollment`. Check the
reported registration UID, approval, project and graph before using the
`admission` List. The CLI only renders the list. Infrastructure installs the
Application and Namespace policies and their Deny bindings first, verifies
the observed policy generations and CEL type checks, then applies
[access.yaml](../qualification/checkout-hold/manifests/access.yaml) to enroll
`checkout-writer`, `checkout-installer` and `checkout-v1`. Use
[argocd-accounts.json](../qualification/checkout-hold/argo-merge-patches/argocd-accounts.json)
and [argocd-rbac.json](../qualification/checkout-hold/argo-merge-patches/argocd-rbac.json)
as JSON merge patches for `argocd-cm` and `argocd-rbac-cm`, respectively, in
`argocd`. Preserve all unrelated accounts and policy entries. Disposable kind
and audit setup lives with the [rehearsals](../tests/checkout_rehearsals/kind).

This hold applies to the dedicated Argo controller across the target. Kubernetes
allows the checkout writer to preview the root and the controller to preview
its selected Applications and namespaces using server-side create dry-runs.
Persisted graph writes are closed. The installer and V1 accounts have no
writer binding. Operations retains token issuance authority.

Qualify the writer and controller with short-lived tokens. Preview the approved
root and each child. Repeat the controller requests with a fourth namespace,
renamed child, changed digest, changed path, default project, enabled auto-sync,
and omitted auto-sync enabled field. Require an admission denial for each.
Check both installer identities are denied a direct Kubernetes create. For
Argo use short-lived account tokens and a disposable, reconciliation-skipped
Application in the project. Verify an authenticated get, then require
`argocd app sync --dry-run` to return an applications/sync permission denial.
Revoke the tokens, remove the disposable Application by UID and read back the
absence of the checkout graph. Keep the hold in place pending separate
authorization for a persisted create.

### Create the approved checkout root with sync held

This transition requires a separate Operations decision for one current preview.
Infrastructure owns the target, registration and admission enrollment. Use this
procedure on a disposable target for qualification. Keep `perfeng/checkout-13`
under its current hold until Operations authorizes live create against a new
preview. The production publication gate remains a separate decision.

1. Keep the two installed Deny bindings and the namespace hold in effect.
   Infrastructure provisions the dedicated `checkout-root-creator` ServiceAccount
   with [root-creator.yaml](../qualification/checkout-hold/manifests/root-creator.yaml),
   then installs [root-create-target-identity-read.yaml](../qualification/checkout-hold/manifests/root-create-target-identity-read.yaml).
   The initial grant permits only a named GET on the `kube-system` Namespace
   to verify the target UID. The normal installer and V1 sessions use their
   existing observation credentials. The registered Infrastructure observer for
   this ceremony needs named GET access to the four admission objects and the
   creator ServiceAccount. Record the ServiceAccount UID, AppProject UID and
   Infrastructure registration. Keep the writer kubeconfig with Operations.
2. With the verified retained directory and refreshed Operations enrollment,
   render the proposal. This command makes no writes to the target.

   ```bash
   python -m handoff preview-root "$RELEASE_DIRECTORY" "$DESCRIPTOR_DIGEST" \
     --registration "$REGISTRATION" --checkout-enrollment "$ENROLLMENT" \
     --hold-project-uid "$PROJECT_UID" --create-writer-uid "$CREATOR_UID" > "$PROPOSAL"
   ```

   Operations reviews the exact signed release policy, descriptor, cluster
   UID, root-only project and UID, root and member diff, writer UID and
   installed guard UIDs and generations. Require the root and every checkout member to
   be absent under the installed hold. Preserve the reviewed native
   `replaceApplicationPolicy` object in Operations custody. Both Infrastructure
   and the installer use that same object. The release signature and Operations
   policy continue to come from the enrolled release verifier.
3. After Operations authorizes the proposal, Infrastructure rechecks that
   the approval, target, project, guard and diff are current. Replace only the
   existing Application policy using the rendered `resourceVersion` as a
   compare-and-swap precondition. A conflict requires a new review. Protect
   the policy, bindings, project and writer binding from other writers for the
   full ceremony. The bindings stay installed through the replacement.

   ```bash
   jq -e '.replaceApplicationPolicy' "$PROPOSAL" > "$CREATE_AUTHORIZATION"
   kubectl --kubeconfig "$INFRASTRUCTURE_KUBECONFIG" --context "$CONTEXT" replace -f "$CREATE_AUTHORIZATION"
   ```

   Verify the new policy generation and absence of type-check warnings. Read
   back both Deny bindings and confirm direct installer/V1 create and sync,
   and controller persistence, are still denied on the qualified configuration.
   The original `checkout-writer` RoleBinding stays installed. The replaced
   Application policy denies its persisted writes while allowing the approved
   root CREATE for the dedicated creator UID. Only then enroll
   [root-create-grant.yaml](../qualification/checkout-hold/manifests/root-create-grant.yaml).
   Operations issues a short-lived root-creator token whose lifetime fits inside
   the reviewed release-policy freshness window. Use a separate kubeconfig for
   that token with the registered context, server and CA.
4. Run the supported create route in the Operations execution session.

   ```bash
   python -m handoff create-root "$RELEASE_DIRECTORY" "$DESCRIPTOR_DIGEST" \
     --registration "$REGISTRATION" --checkout-enrollment "$ENROLLMENT" \
     --authorization "$CREATE_AUTHORIZATION" --writer-kubeconfig "$WRITER_KUBECONFIG"
   ```

   The route revalidates the signed release, bound preview, project, writer
   identity and guards. It submits a named Kubernetes CREATE only on absence.
   The Application policy admits the reviewed root spec and exact Kubernetes
   owner reference only for the authenticated creator ServiceAccount UID. It keeps root updates, deletes
   and operations closed and keeps children and namespaces in dry-run.
   Independently read the resulting root UID, owner reference, desired
   fields and held state with the registered observer. Read back zero child
   Applications, zero checkout namespaces and no sync operation before handing
   off. Record prompts, requests and persisted effects separately.

An accepted request can lose its response. Start a fresh process in an empty
working directory with the original retained release, current enrollment,
registration and Operations authorization. The installed policy under the
original Deny binding, the attested absence under the earlier hold, and the
stored owner reference to the same live ServiceAccount UID establish ownership. An equivalent spec alone
cannot establish ownership. Recovery of the authorized UID makes no CREATE
request. If an earlier request is still in flight, Kubernetes name uniqueness
allows one persisted effect while the same guard prevents deletion and reuse.
If the root still appears absent, retry only under current authorization and
the same guard. A changed guard UID or an unexpected generation, including
a policy or binding loosened and later restored, invalidates the review.
Refuse on ownership, project, approval or guard drift and keep sync held
for Operations reconciliation.

Keep the owning ServiceAccount for the lifetime of the root. Kubernetes can
garbage-collect dependents when their owner disappears. Token rotation and
withdrawal use scoped credentials and the RoleBinding; deleting or replacing
the owner requires a separately reviewed lifecycle transition.

On withdrawal, Operations stops dispatch and Infrastructure removes the create
grant and restores the dry-run-only policy by conditional replacement while
retaining both bindings. Allow for admission propagation and drain accepted
requests before claiming the write authority is closed. Re-observe the root
by UID and keep the checkout held. The admission rule does not resolve a
withdrawn Operations release policy or changing AppProject atomically with
CREATE. Current policy checks and the protected ceremony cover this proposal.
Privileged target edits, restore and writer transfer require separate owner
resolution. [Per-effect decision #18](https://github.com/stanimirivanov/perfeng-deploy/issues/18) · [Admission qualification #25](https://github.com/stanimirivanov/perfeng-deploy/issues/25)

#### Reproduce root recovery without a cluster

The [root regression](../tests/activation/test_root_create.py) runs the
maintained `create-root` path. Use the pinned Cosign executable described
below. No Kubernetes credentials or extra installer command are needed.

```sh
report=$(mktemp "${TMPDIR:-/tmp}/root-recovery.XXXXXX.xml")
uv run --locked --extra publisher pytest -q -o junit_family=xunit1 \
  --junitxml="$report" tests/activation/test_root_create.py
```

The test acquires the signed fixture through a loopback registry and verifies
the retained release, Operations approval and policy. The recording target
supplies synthetic cluster, project, guard and creator identities. Preview
checks absence before installing the reviewed admission transition. The test
derives the expected named root and owner from that preview and compares
the exact outgoing bytes before interpreting the result.

Inspect the generated JUnit property `recovery`. Match the descriptor and
request digest to this invocation. The first reply is lost. A new process
starts in an empty directory with the original session inputs and queries
the same recording target through the registered observer. Compare the
root UID, project, cluster and creator reference across both results.
Expect one CREATE, one effect, zero recovery CREATEs and sync held.
Even a successful reply without an observable root stops. Missing identity,
foreign ownership or changed authority requires reconciliation before sync.

The [disposable Kubernetes evidence](https://github.com/stanimirivanov/perfeng-deploy/pull/87#issuecomment-7579298569)
belongs to #82. It includes a competing CREATE that returned 409, so two
initial POSTs produced one root. The offline test has no competitor. Neither
result establishes an external Job or storage effect.

#### Disposable target qualification

For the disposable regression, prepare fresh, single-node Kubernetes v1.35.0
kind clusters on a local Docker Unix socket. Use `perfeng-82-disposable`
for the primary and `perfeng-82-foreign` for the foreign control. To select a
different pair, set `PERFENG_ROOT_CREATE_CLUSTER` to the primary kind name
in the form `perfeng-<name>-disposable`. Name its foreign control
`perfeng-<name>-foreign`. Use a fresh `argocd` namespace on each. Install
Argo CD 3.5.2 on the primary and its CRDs only on the foreign control.

Create each cluster with its own `--kubeconfig` output. Put the standalone
kind admin files in a private directory as `admin.kubeconfig` and
`foreign.kubeconfig`, respectively. Keep the corresponding kind clusters
running. The preflight checks both files even when running only one test.
It compares each with the owning kind control plane's configuration,
including its context, loopback HTTPS endpoint, embedded CA and client
credentials. The rehearsal uses private snapshots and reads the
`kube-system` identity, the `argocd` namespace, and the Argo Applications and
AppProjects APIs on both targets before any mutation. The primary also needs
the Argo ConfigMaps, the server Service with port 443, a loadable server
certificate in `argocd-secret`, and the initial admin credential. The checks
report failed prerequisites without printing credential values. A missing
file, a different cluster behind loopback, a kubeconfig override or a remote
Docker endpoint causes a setup error. The rehearsal resolves relative
`PATH` entries at startup, disables kuberc defaults for all kubectl calls, and
uses the explicitly selected loopback endpoint for Argo CLI calls.

Install the checkout's locked publisher and test dependencies. On the host
make `kind`, `docker`, kubectl v1.35.0, Argo CLI 3.5.2, `git`, `curl`
and `openssl` available. Set `PERFENG_TEST_COSIGN` to the executable
Linux AMD64 Cosign 3.0.2 pinned by the
[checkout workflow](../.github/actions/stage-cosign/action.yml).
The shipped acquisition command verifies the pin and the bundled fixture
proof before the rehearsal creates resources. From the Deploy checkout,
set `PERFENG_ROOT_CREATE_LAB` to opt in.

```bash
PERFENG_ROOT_CREATE_LAB="$DISPOSABLE_KUBECONFIG_DIRECTORY" \
  uv run --locked --extra publisher pytest -q -s --tb=short \
  tests/checkout_rehearsals/test_root_create_live.py
```

The rehearsal invokes the Handoff CLI in subprocesses, including acquisition
from the loopback fixture registry and refusal on the foreign target. It
checks the intercepted Application POST and body against the reviewed request.
The shim records the native acceptance, including the root UID and request
body hash, and holds the reply. The harness interrupts and reaps its own
Handoff process group. Independent reads match the created root UID and owner. API request counters require one 201 and one competing 409. The recovery
process starts from an empty directory with separately retained inputs and
must report the same UID with zero CREATE attempts or API requests.

Review the structured denial evidence alongside Application and namespace
readback. Native Kubernetes self-reviews authenticate each ordinary account
and confirm that authorization denies the exact operation. The actual probe
then returns 403 `Forbidden`. Guarded requests return 422 `Invalid` with
the expected policy and binding in the admission cause. The Argo API reports `PermissionDenied` for
both ordinary accounts. The root stays held with no operation, children or
new namespaces. Destroy the two disposable clusters after recording the
sanitized result.

## Reconcile the approved checkout root

This route is qualified on the dedicated disposable checkout. A separate
live transition and authorization remain under
[#83](https://github.com/stanimirivanov/perfeng-deploy/issues/83). Keep
`perfeng/checkout-13` and production held.

1. Complete [root creation](#create-the-approved-checkout-root-with-sync-held).
   Retain the #82 native authorization and the returned root UID. Infrastructure
   enrolls the separate sync ServiceAccount from
   [root-sync-writer.yaml](../qualification/checkout-hold/manifests/root-sync-writer.yaml).
   Keep both grants and the writer credential held during review.
2. Render the root-stage observation and the conditional policy replacements.
   Use the retained release, current Operations enrollment, and the same
   target registration used for root creation.

   ```sh
   python -m handoff preview-root-sync "$NEW_DIRECTORY" "$DESCRIPTOR_DIGEST" \
     --registration "$TARGET_REGISTRATION" --checkout-enrollment "$CHECKOUT_ENROLLMENT" \
     --create-authorization "$ROOT_CREATE_POLICY" --evidence "$STAGE_EVIDENCE_DIRECTORY" \
     --writer-uid "$ROOT_SYNC_WRITER_UID" > "$ROOT_SYNC_PREVIEW"
   ```

3. Operations reviews the exact add-only diff, root owner checkpoint, target
   and project UIDs, current release, and the native operation with the diff
   digest in Argo's operation info. Infrastructure extracts `replacePolicies`
   from the approved report and replaces the two native policies using their
   observed resource versions. Keep both Deny bindings installed. Check both
   observed generations and CEL warnings. After the replacements take effect,
   apply [root-sync-grant.yaml](../qualification/checkout-hold/manifests/root-sync-grant.yaml)
   for named root GET and PATCH, then
   [root-sync-target-identity-read.yaml](../qualification/checkout-hold/manifests/root-sync-target-identity-read.yaml)
   for named GET on the `kube-system` Namespace to verify the target UID.
   Use Argo CD 3.5.2 with annotation resource tracking and the enrolled
   controller identity. Keep the creator and sync writer credentials
   separate from the observer and ordinary installer sessions.
4. Dispatch with the separate writer on the protected route.

   ```sh
   python -m handoff sync-root "$NEW_DIRECTORY" "$DESCRIPTOR_DIGEST" \
     --registration "$TARGET_REGISTRATION" --checkout-enrollment "$CHECKOUT_ENROLLMENT" \
     --create-authorization "$ROOT_CREATE_POLICY" --evidence "$STAGE_EVIDENCE_DIRECTORY" \
     --authorization "$REVIEWED_ROOT_SYNC_POLICIES" --writer-kubeconfig "$ROOT_SYNC_WRITER_CONFIG"
   ```

The installer re-runs `verify-stage` for `root` immediately before the
conditional JSON Patch. The reviewed release and current evidence must
still pass. The API patch tests the root UID and resourceVersion before adding
the approved Argo operation. Argo records the original operation and its
result in the root Application. After interruption, use the same command in
a fresh process with the current authorization and independently retained
inputs. The installer observes the original operation and verifies the
expected tracked objects. It refuses to adopt pre-existing or foreign
members and stops on a failed or unrecognized operation. A completed
checkout root has the original UID, seven manual-sync children and three
tracked namespaces. Keep foundation sync held. Namespace-dependent Secret
delivery is verified at the foundation stage under separate authority.

### Rehearse on disposable Argo

Create a separate single-node Kubernetes v1.35.0 kind cluster on a local
Docker Unix socket. The default name is `perfeng-83-disposable`. To select a
different name of the form `perfeng-<name>-disposable`, set
`PERFENG_ROOT_SYNC_CLUSTER` to that name. The rehearsal derives the context
and audit control-plane node from the same name. Use a short private lab
directory such as one created by `mktemp -d /tmp/perfeng83.XXXXXX`. Copy the
[metadata audit policy](../tests/checkout_rehearsals/kind/root-sync-audit.yaml)
to `audit-policy.yaml` in the lab. Substitute its lab directory for
`__LAB_DIRECTORY__` in
[the kind configuration](../tests/checkout_rehearsals/kind/root-sync-kind.yaml)
and save it as `kind.yaml`. Use a standalone kubeconfig and pass its context
explicitly for every setup command.

```sh
CLUSTER=${PERFENG_ROOT_SYNC_CLUSTER:-perfeng-83-disposable}
kind create cluster --name "$CLUSTER" --image kindest/node:v1.35.0 \
  --config "$LAB/kind.yaml" --kubeconfig "$LAB/admin.kubeconfig" --wait 120s
kubectl --kubeconfig "$LAB/admin.kubeconfig" --context "kind-$CLUSTER" create namespace argocd
kubectl --kubeconfig "$LAB/admin.kubeconfig" --context "kind-$CLUSTER" \
  create -n argocd -f "$ARGO_3_5_2_INSTALL_YAML"
```

Wait for the Argo controller, repository server and API server to be ready.
Keep the lab's `admin.kubeconfig` and `audit-policy.yaml` in place. Provide
`kind`, `docker`, `git`, `curl`, kubectl v1.35.0, Argo CLI 3.5.2 and the same
locked Python dependencies and pinned Cosign used for root-create qualification.
The sync lab checks the same Argo prerequisites as the root-create primary
and verifies the root-stage inputs before installing the hold.

Set `PERFENG_ROOT_SYNC_RELEASE` to the retained output directory from the
anonymous installer. Include its receipt, policy, approval, membership
evidence and complete OCI layout. Set `PERFENG_ROOT_SYNC_DESCRIPTOR` and
`PERFENG_ROOT_SYNC_BUNDLE` to the independently reviewed full `DESCRIPTOR_REF`
and `BUNDLE_REF` from the public acceptance case. Set
`PERFENG_ROOT_SYNC_TRUSTED_ROOT` to the trusted-root file whose digest appears
in the retained policy. The rehearsal checks the selected kubeconfig and live
`kube-system` identity using the local kind control plane.

Before creating a lab copy, the rehearsal compares the receipt to both
reviewed references and verifies the original layout by digest. The OCI
descriptor binds the release graph and inventory. The separate OCI proof
manifest names that descriptor as its subject and binds the Sigstore bundle.
The Operations DSSE policy and approval and the proof of Git membership are
external records. The rehearsal uses the retained statements as input for a
disposable policy and generates its own lab key, Git commit and approval.
It refuses extra layout entries and symlinks, copies only the regular metadata
and reachable OCI blobs, and writes a new receipt and all three lab records.
The shipped `preview-root` verifies the replacement approval against the lab
enrollment and retained Git proof, and revalidates the copied layout and
offline Sigstore provenance with pinned Cosign before the first Kubernetes write.
This establishes that the disposable path accepts the same release bytes
with the lab approval. For authentic Operations acceptance, use the
[public read-only case](#accept-the-exact-public-checkout-without-a-target).

The rehearsal then creates the root through the shipped #82 command. It records the exact
JSON Patch and verifies its UID and resourceVersion tests and reviewed Argo
operation before forwarding. The shim holds the accepted reply while the
harness interrupts and reaps its own Handoff process group. The result includes the intercepted PATCH
route, request body hash and the matching audit event for the enrolled writer's
single HTTP 200 response. Independent root readback confirms the operation.
A fresh process must recover the same operation with zero patch attempts and
zero additional writer requests. The live JSON records the full descriptor
and proof references and marks the approval scope as `disposable-lab-only`.
Both rehearsals allow only the shipped read-only kubectl invocations and the
reviewed mutation. Unexpected invocations or an absent interception fail the
rehearsal.

The audit window covers application PATCH requests, Jobs, Pods and ConfigMap
effects in the three release namespaces. The test checks Kubernetes RBAC,
admission and Argo sync and override decisions against protected Application
readback before and after reconciliation. Both rehearsals bound startup and
cleanup of the Argo port-forward. A missing admission policy and a policy that
fails to observe its current generation have separate diagnostics. Destroy
only the disposable cluster after recording sanitized evidence.

```sh
PERFENG_ROOT_SYNC_LAB="$LAB" PERFENG_ROOT_SYNC_RELEASE="$RETAINED_CHECKOUT" \
  PERFENG_ROOT_SYNC_DESCRIPTOR="$DESCRIPTOR_REF" PERFENG_ROOT_SYNC_BUNDLE="$BUNDLE_REF" \
  PERFENG_ROOT_SYNC_TRUSTED_ROOT="$CHECKOUT_PUBLIC_TRUSTED_ROOT" \
  uv run --locked --extra publisher pytest -q -s --tb=short \
  tests/checkout_rehearsals/test_root_sync_live.py
```

The default pytest run collects both rehearsals. Each skips unless its own
lab directory setting is present. To check collection and refusal paths
without a lab, run the preflight and rehearsal support tests through the locked
checkout. The support checks cover warning and failure output from port-forward,
missing and unready admission policies, missed interception and denial reporting.

```sh
uv run --locked --extra publisher pytest --disable-socket --collect-only -q tests/checkout_rehearsals
uv run --locked --extra publisher pytest --disable-socket -q \
  tests/test_checkout_lab_preflight.py tests/test_checkout_rehearsal_support.py
PERFENG_TEST_COSIGN="$COSIGN" uv run --locked --extra publisher pytest -q \
  tests/test_public_installer.py tests/test_operations_approval.py
```

### SeaweedFS server Secret qualification

Writer handover for the first create of `perf-platform/perfeng-s3-server-auth-v3`
is **held**. On disposable Kubernetes v1.35.0, removing the RoleBinding denied a
fresh POST. A request whose headers had already reached the API server completed
after withdrawal and returned AlreadyExists. The existing immutable Secret
prevented a second creation. An RBAC readback alone cannot establish that all
previously authorized requests have drained. Keep successor writes disabled.

The disposable conformance case is
`tests/checkout_rehearsals/test_e3_first_create_live.py`. Supply a fresh kind
target with the checkout metadata audit profile, its private admin.kubeconfig
and registration.json (context and kubeSystemUid) under PERFENG_E3_LAB.
The test refuses a different UID or server version. It creates synthetic
credentials, correlates the independent metadata read with the attempt and API
audit, and compares the recovered UID and resourceVersion with the witnessed
creation receipt. Its observer has named Secret GET permission: requesting
PartialObjectMetadata limits returned data, while RBAC would also permit a
full GET. Keep that identity in trusted custody. See Deploy #25 and #131.

#### Verify a former writer has drained on a disposable single-server target

Operations can measure the remaining requests for the sole Secret CREATE grant.
Infrastructure must enable metadata auditing from **before the first grant**.
The qualified configuration uses one Kubernetes v1.35.0 API server, the
[Secret audit policy](../tests/checkout_rehearsals/kind/secret-drain-audit.yaml)
and `--audit-log-mode=blocking-strict`. Both RequestReceived and
ResponseComplete go to the local audit log. The response-only profile used in
the original first-create test cannot support this check.

1. Keep the successor unbound. Withdraw the former writer's only Secret CREATE
   grant. Keep its ServiceAccount UID permanently retired from writes. Verify a
   fresh POST from that UID reaches the same server and produces an audited
   RBAC denial. This marks the withdrawal on that server.
2. Starting before the grant, pair **every** Secret CREATE for the former UID
   by auditID, including requests whose Secret name is unknown at
   RequestReceived. At the denial marker, each unmatched RequestReceived is
   still outstanding. Hold the successor until each has a ResponseComplete.
   A timeout or quiet interval gives no release signal.
3. Reconcile every terminal result and persistent effect. In this case one
   create succeeded and one conflicted with the existing object. Independently
   read the named object's metadata, verify its attempt, and confirm the same
   UID and resourceVersion after the conflict. Keep the grant withdrawn on
   missing evidence, unexpected effects, ambiguous outcomes, changed server
   incarnation or a gap in audit custody.
4. Only on the disposable target, bind a fresh attempt and successor identity
   after reconciliation, then give that identity the scoped grant. A server-side
   dry-run for the retained name can verify the successor reached admission
   without modifying the original Secret. The old admission parameters may briefly
   deny the successor after RBAC permits it. Repeat only the non-persisting probe
   on that specific denial and hold if the current rule never takes effect.

To reproduce, provision a fresh `perfeng-drain25-disposable` kind target
using the [root-sync kind template](../tests/checkout_rehearsals/kind/root-sync-kind.yaml)
with the lab directory substituted, the Secret audit policy mounted as
`audit-policy.yaml`, and `audit-log-mode: blocking-strict` added under the
API server extraArgs. Use the same private admin.kubeconfig and registered
context/kubeSystemUid format as the first-create rehearsal. Set
`PERFENG_DRAIN_LAB` to that directory and run
`pytest -q tests/checkout_rehearsals/test_secret_drain_live.py`.

This qualification covers a single uninterrupted audit file and API server
with a known, exclusive RBAC configuration. Multiple API servers, restored or
incomplete logs, alternative grants and mutations other than Secret CREATE
require separate qualification. The checkout handover remains held.

#### Deliver and recover the first SeaweedFS server Secret on the disposable target

For the registered three-node disposable checkout, Infrastructure selects
`metadataAudit: true` **before creation**. Operations verifies the registration
and saves a private copy of that Infrastructure registration at
`$CHECKOUT_ENROLLMENT/first-create/<kube-system-uid>.json`. Use the separate
Deploy observer registration for the same context and UID. The original
single-node storage lab uses its fixture's independently verified
`first-create/storage-lab.json` containing the context and kube-system UID.

Operations enrolls the independent Storage owner key **before** dispatch.
For the original single-node lab, use the [metadata audit profile](../tests/checkout_rehearsals/kind/storage-dispatch-audit.yaml)
from before the grant, with blocking-strict logging. Retain the server identity,
audit file and authoritative observation of absence. The source of the private
package is Storage custody. Only the approved disposable first-create scope may exercise this route.
The [delivery fixture](../tests/storage/first_delivery.py) supplies SOPS JSON
and its adjacent `.jwt` authorization. Set `PERFENG_TEST_SOPS` to the pinned
3.13.3 Linux amd64 executable. The two independent enrollments contain
`storage.json` with the synthetic issuer's hex Ed25519 public key in `publicKey`
and a sorted pair of age recipients in `recipients`. Protect enrollment from
the package supplier. The writer uses `operator.age` in `$ENROLLMENT/first-create`.
The observer uses only `recovery.age` in `$OWNER_ENROLLMENT`.
Each verifies the ciphertext digest, expiry, version, destination, descriptor,
target UID and recipients before decryption. Keep both keys, the package and
all Secret values out of the report. An expired or unverifiable delivery holds
the attempt. Never substitute plaintext or recreate a spent claim.

Operations creates the immutable e3-first-create admission parameter and a
namespaced ConfigMap named e3-server-dispatch with explicit immutable=false.
Its data binds descriptor, targetUid, requirementDigest, namespace, secretName,
secretKey, actor, actorUID, attempt and packageVersion. Install the
[claim admission policy](../qualification/e3/server-dispatch-policy.yaml)
and the [Secret admission policy](../qualification/e3/first-create-policy.yaml)
with server-side apply (field manager `kubectl`) before granting access.
The grant verifies both policies and bindings with server-side diff. Resolve an
existing ownership conflict only after checking the live specs against the reviewed files.
The Secret admission parameter must include the enrolled
secretKey. A prior parameter missing this field holds until Infrastructure
reviews enrollment. The writer needs named GET for kube-system and both
ConfigMaps, named PATCH for the dispatch claim, and the admission-constrained
Secret CREATE grant. Keep claim creation/deletion, policy changes, registration
and owner signing under independent custody.

Install the two maintained admission policies and Deny bindings, the immutable
writer parameter, ServiceAccount and narrowly scoped `first-create` Role.
On the registered checkout use the following command to bind that Role after
reviewing these inputs:

```sh
PYTHONPATH=src python -m qualification.e3 grant-first-create \
  --registration "$CHECKOUT_REGISTRATION" --enrollment "$CHECKOUT_ENROLLMENT" \
  --release "$NEW_DIRECTORY" --digest "$DESCRIPTOR_DIGEST" --evidence "$STAGE_EVIDENCE_DIRECTORY"
```

The command checks the native API server flags, mounted policy digest and a
fresh pair of Metadata events from a server-side dry run. It also requires
an unauthorized Secret dry run in the actual namespace to return 422 with
the enrolled attempt annotation in its audit pair. If admission still permits
the probe, keep the writer unbound and recheck after reconciliation. It retains only the
public API endpoint and CA beside the UID enrollment for the writer to compare
before it sends credentials. Protect that directory from writer modification. Missing evidence
holds the grant. If the grant reply is lost, read back the named RoleBinding
before retrying. An unaudited target requires Infrastructure reconciliation
before this step. Keep checkout-13 and production gated.

### Installed foundation enrollment

Use the [installer runbook](installer-runbook.md#foundations--deliver-and-sync-foundations)
on an enrolled disposable target only. The [Deploy decision](https://github.com/stanimirivanov/perfeng-deploy/issues/170#issuecomment-7810842052)
covers the first immutable server Secret and first sync of each foundation. Keep
the existing observer, activation record, saved plan and target registration.
Infrastructure must approve the `foundations` phase in `enrollment/activation.json`
and grant the registered observer a named GET on the selected AppProject in
`argocd`. Before each sync and on recovery, the observer checks the enrolled
UID and compares the entire live spec with both the approved spec and the
release scope. A missing, owned, deleting or changed project stops the command.
Have Infrastructure reconcile the project and its independent approval before
retrying. Keep the writer grants unchanged.

Operations supplies a protected `enrollment/foundations.json` in the session.

| Field | Verified source |
| --- | --- |
| `descriptor`, `targetUid` | Same digest and cluster UID as the approved activation |
| `attempt`, `packageVersion` | Reviewed immutable admission parameter and Storage version |
| `storageUid`, `syncUid` | ServiceAccount UIDs for `perf-platform/perfeng-e3-secret-writer` and `argocd/foundation-sync` |
| `applications` | Map each approved foundation Application name to its observed UID |

Supply `foundations/storage.kubeconfig` and `foundations/sync.kubeconfig` for
those identities, with the enrolled context, API and CA. Restrict sync to
GET and PATCH on the two approved Argo Applications and identity checks.
Protect the enrollment against writer changes. Store the ciphertext and detached
authorization as `foundations/package` and `foundations/package.jwt`. Set
`PERFENG_SOPS` to the verified SOPS 3.13.3 executable. Use only the operator
identity for delivery. The observer retains the separate recovery identity.

Only the invocation that receives acknowledgement of its UID/resourceVersion
conditional transition to immutable=true can send. It makes one TLS POST.
On interruption, preserve the claim, retire the writer's grants and continue
read-only from a fresh directory. An absent Secret with a spent claim holds.
Recreating the claim would discard the evidence used to exclude a second send.

Operations supplies the continuous metadata audit from the same API server
and the sealed claim. Storage uses a fresh installed verify-stage foundations
report and privately reads the named immutable Secret. Run the
[owner observation](../src/qualification/e3/_observation.py) with
trusted local copies of those non-secret records and the private Storage
package. Use the independent owner kubeconfig against the registered target.

```bash
set -o pipefail
kubectl --kubeconfig "$OWNER_KUBECONFIG" --context "$CONTEXT" -n "$NAMESPACE" \
  get secret "$SECRET_NAME" -o json | PYTHONPATH=src python -m qualification.e3 observe --stage "$STAGE_REPORT" \
  --claim "$SEALED_CLAIM" --audit "$AUDIT_JSONL" \
  --enrollment "$OWNER_ENROLLMENT" --package "$STORAGE_PACKAGE"
```

The observation requires one claim creation and one seal by the enrolled writer
before the Secret POST. The observation emits only the UID/resourceVersion, attempt, audit ID and the
existing owner JWT template. Check audit custody separately: a missing interval,
earlier snapshot, rotation, or changed API server holds. The qualification
conservatively holds on unexplained mutations elsewhere in the namespace.
Only after owner verification, sign the template with the enrolled owner key
and rerun verify-stage from the independent installer. The SeaweedFS row can
verify while unrelated PostgreSQL obligations still block foundation sync.
The durable claim survives loss of the writer directory. Lost acknowledgement
of the claim itself or an unresolved external effect holds for independent
resolution. No successor dispatch, live checkout authority or recovery after
cluster restore is established by this procedure.

### Verify all foundation inputs together

On the disposable checkout target, enroll both Database and Storage owner
public keys before delivery. Use one release descriptor, registration and
evidence directory throughout. Run the existing Database procedure first.
With both PostgreSQL rows verified and the SeaweedFS server Secret absent,
`verify-stage --stage foundations` must exit 1 and identify that missing row.

Withdraw the temporary Database create grant. Before enrolling the E3 writer,
Operations accounts for both completed Database creates, confirms that no
Secret request is outstanding and records the end of that audit prefix. Keep
the entire log in custody. The Storage reviewer uses the continuous interval
from that recorded position through withdrawal and readback. The server,
audit file and prior prefix must still match. An interval selected after
dispatch cannot establish what was in flight at enrollment.

Use the E3 first-create and recovery procedure, then rerun the same stage
command from a fresh shell. Require exit 0, `eligible: true`, and the verified
UID/resourceVersion for every due row. For this release those are the PostgreSQL
TLS and password Secrets and the SeaweedFS server Secret. The disposable check
removes one Database receipt, observes the stage block, restores the receipt
and verifies the identical report with no additional Secret writes.

This is a point-in-time input checkpoint. Foundation sync requires its own
authorized route and fresh verification. PostgreSQL and SeaweedFS Ready,
integrated NEW-01 acceptance and the first Console Run remain later checkpoints.

### Rehearse guarded foundation sync on a disposable target

For the storage first-create rehearsal above, set `PERFENG_FOUNDATION_SYNC=1` to continue from the verified three-Secret checkpoint. Use the same fresh, registered Kubernetes v1.35.0 target, with the audit profile at `tests/checkout_rehearsals/kind/storage-dispatch-audit.yaml`. Install the Infrastructure-pinned Argo CD v3.5.2 on that target, label its node `workload=control-plane`, and provide a working default StorageClass and public registry access.

For installed verification set `PERFENG_INSTALLER` to the absolute wheel launcher and `PERFENG_ROOT_SYNC_RELEASE` to the approved disposable session’s `anonymous` directory. Run `pytest -q tests/checkout_rehearsals/test_storage_dispatch_live.py`. The rehearsal enrolls the two approved Applications, an AppProject and a short-lived, two-Application writer. Before each first sync the command reads the approved Application, checks the writer and target, and runs the complete installed stage verifier. The final JSON Patch tests the Application UID and resourceVersion. If the reply is uncertain, inspect the Application operation and Kubernetes audit before recovery.

On a registered disposable checkout the sync writer uses the UID-bound API endpoint and CA retained by the audited first-create enrollment. Both the writer and observer must select that connection. Recheck each foundation Application’s UID and digest before its first sync.

The rehearsal presents expired owner evidence before each authorized attempt, counts received PATCH requests, and waits for Argo to sync the approved digest and both StatefulSets to report Ready. A repeat call checks current evidence and requires a healthy Application with the approved UID, spec, initiator and matching compared, requested and completed revisions. It sends no PATCH. Hold on any ambiguity. The lab directory retains the non-secret result in `foundation-sync.json`. This point-in-time check and the disposable writer's RBAC grant qualify the supported route only. Checkout-13 and production require their own protected writer enrollment.

#### Isolated candidate compatibility

The [opt-in fixture](../tests/checkout_rehearsals/test_foundation_candidate_live.py)
tests only the recorded 4.58 build from Deploy `e785646`. It cannot approve
a release or replace the signed installer rehearsal. Reproduce the offline OCI
layout at that revision with the default qualification repositories. Supply the
layout at `$PERFENG_STORAGE19_LAB/layout` on a new single-node
`perfeng-storage19-disposable` lab with the audit settings above and no
Applications. Mirror its workload manifest by digest to the node's private
TLS registry at port 5500, repository `disposable/argo`. Enroll its CA in
Argo's repository server and controller. The fixture changes only the
repository address in the selected Application specs. It rechecks immutable
input bytes and identities before each fixture PATCH. It uses synthetic
Storage authority and test credentials and never creates an installer receipt.

Set `PERFENG_CANDIDATE_UID` to the independently observed kube-system UID,
`PERFENG_CANDIDATE_DIGEST` to the selected descriptor and `PERFENG_TEST_SOPS`
to the pinned executable. Select only the candidate test on that fresh lab.
Preserve the sanitized server and readiness results before retiring the lab.
Any failed attempt ends that lab's use. Never reuse its credentials or PVCs.

### Disposable checkout workload sync

### Infrastructure handoff and project reconciliation

Keep one private installer session per target UID. Infrastructure retains the
approved and applied plan at `activation/saved.tfplan`, its completed registration
at `enrollment/first-create/<uid>.json` and the reviewed API server and CA object
at `enrollment/first-create/<uid>.cluster.json`. Use a scoped observer registration
at `workloads/registration.json`, never the administrator kubeconfig for dispatch.
Infrastructure supplies the trusted local `enrollment/activation.json` alongside
the existing enrollment. This is a handoff, not a new provider output or a grant.

| Field | Infrastructure evidence |
| --- | --- |
| targetUid, registrationSha256, appliedPlanSha256 | Live kube-system UID and lowercase SHA-256 hex of the exact registration and applied plan bytes |
| descriptor, projectUid | Approved sha256 digest and original checkout AppProject UID |
| phase, spec | Current approved phase and its complete Argo spec, including any role boundaries |
| creatorUid, syncUid | Distinct enrolled ServiceAccount UIDs for the respective previews |

Run `perfeng-install compare-project "$CHECKOUT_SESSION"` before a transition and
after each change. Deploy derives the three desired specs from the receipt.
The JSON compares observed and Infrastructure-approved scope against the selected
phase. An absent project, replacement or foreign owner stops inspection. A false
`matches` is a drift report and blocks root actions. Infrastructure monitors this
comparison after install and corrects drift under change control. Deploy fixes
unexpected requirements in a newly approved release. Never apply the diff blindly.

Keep root scope through sync. Infrastructure installs the reviewed conditional
policy from `replaceApplicationPolicy` and supplies `activation/create.json` and
`activation/creator.kubeconfig`. Only after the separate sync review install
`replacePolicies`, supplying `activation/sync.json` and `activation/sync.kubeconfig`.
Retain root-stage owner evidence in `evidence/`. The installer reuses native
admission and checks current approval on resume. It never writes the project.

Infrastructure independently authorizes the foundations and then workloads
specs with UID and resourceVersion preconditions, updating the enrolled phase
and spec at each transition. Scope applies project-wide. Verify only the approved
Applications use this dedicated project before any change, keep unrelated apps
out by admission and preserve direct-sync denials. Explicit Role and RoleBinding
destinations include perf-generators. No preparation Job is replayed.

Use the target's own Infrastructure registration and UID-bound API and CA
enrollment. The storage lab fixture alone cannot authorize workload sync.
Verify the scoped writer and observer point to that same connection. A target
mismatch or stale workload verdict stops dispatch. Refresh the affected evidence
before retrying on the same target.

Enroll only the selected manual child Applications. For each first sync use
`python -m qualification.e3 workload-sync` with the same `--release`, `--digest`,
`--enrollment`, `--registration` and `--evidence` as the stage verifier. Supply
the scoped `argocd/workload-sync` credential with `--writer`, the released
Application name with `--application`, and its observed UID with `--uid`.
The route rechecks the workloads verdict immediately before each dispatch.
On an uncertain acknowledgement inspect the Application UID and operation state
before taking any further action. A missing owner assertion holds all dispatch.

Use `python -m qualification.e3 workload-destinations --release RELEASE --digest DIGEST --enrollment ENROLLMENT`
to compare the verified graph with the project's local destinations. The Control Plane Role
and RoleBinding for `control-plane-job-controller` explicitly target `perf-generators`.
For an already extended project, compare its complete spec with the reviewed patch result
and apply only the missing destination with UID, resourceVersion and spec preconditions.
After this repair, supply `--retry-finished` with the failed Control Plane operation's
exact `finishedAt` on the same workload-sync route. Inspect the result before further action.


### Upgrade Console on the enrolled disposable checkout

From the reviewed Deploy checkout, run the command below with the signed release session directory. The directory contains the anonymous installer receipt in `anonymous/`, its current Operations enrollment in `enrollment/`, and the target registration and owner evidence in `workloads/`.

```sh
python -m qualification.e3 upgrade-console "$CHECKOUT_SESSION"
```

The installer selects the Console graph from the verified receipt and reads the previous operation from Argo. It uses the Infrastructure connection enrolled for audit70-disposable to update the existing admission policy and Application source with UID and resourceVersion tests. Short-lived ServiceAccount credentials provide the metadata reads and guarded sync. The owner assertions must cover this release and the observed input versions. The installer rechecks the workload verdict immediately before dispatch.

After interruption, run the same command from a fresh shell. It recognizes completed admission and source updates, observes a pending sync, and verifies the approved graph is Synced and Healthy. A foreign spec, failed operation, stale approval or missing owner evidence holds the upgrade. Inspect the reported condition before proceeding. After readiness, sign in through the Gateway, look up the existing Run and verify its original report.

### Submit or resume the disposable CI checkout Run

This checkout-only procedure is an offline proposal under #165. The installed
operator commands still refuse submission. Keep live dispatch held for #174.

Use the approved session and the scoped observer in `workloads/registration.json`.
Infrastructure must independently enroll the Gateway in
`enrollment/first-create/<kubeSystemUid>.gateway.json` alongside the target
and cluster records. The JSON object has exactly these four fields.

| Field | Enrolled value |
| --- | --- |
| `targetUid` | Registered kube-system UID |
| `issuer` | `https://issuer.checkout-439.test:18459/realms/checkout-439` |
| `api` | `https://api.checkout-439.test:18459` |
| `caSha256` | Lowercase hexadecimal SHA-256 of the approved Gateway CA file bytes |

Keep the checkout DNS names bound to this target. Obtain the CA independently
of the endpoint being checked. The command checks the Kubernetes API, CA and
live cluster UID using only the registered stage-observer account. It checks
that identity with kubectl auth whoami and snapshots the matched Gateway trust before token exchange.

Obtain fresh owner JWTs for **run** in `run/evidence/` using the selected
release and observer. Workload assertions have a different scope. Include all
due consumers and the reporting Secret `perfeng-s3-uploader-auth`. The command
runs `verify-stage` under the session lock before every potentially creating POST.

For a deliberately new attempt in a fresh session use

```sh
python -m qualification.e3 submit-run "$CHECKOUT_SESSION" --start --ca "$GATEWAY_CA" --ci-key "$CI_KEY"
```

The recorded transport can lose the create reply after committing one row.
Preserve the private session including `ci-run/`. After an interruption or a
stage refusal with a saved intent, restore the original inputs, refresh any
stale assertions and resume from a fresh process with

```sh
python -m qualification.e3 submit-run "$CHECKOUT_SESSION" --resume --ca "$GATEWAY_CA" --ci-key "$CI_KEY"
```

Resume returns a matching saved acceptance without token exchange or Run POST.
An unresolved attempt reuses the original principal, key and request within the
24-hour retention window with a one-minute safety margin. If the intent is
missing, malformed, expired or predates the Gateway binding, stop and reconcile
the original attempt with the Control Plane. Never switch sessions or use
`--start` to work around an uncertain result.

The wheel shares the Run Management replay protocol. It contains no Gateway
submitter or fault switch. For an accepted session use the report stage in
[the installer book](installer-runbook.md) to read the ID and check the
independently registered original. Keep both evidence files private. A local
comparison cannot establish their provenance or replace the named reader.
