# Installer runbook

## Approved inputs

The Go preflight candidate in [#312](https://github.com/stanimirivanov/perfeng-deploy/issues/312)
is limited to offline qualification. It checks the original retained session,
enrolled Cosign 3.0.2 and policy-bound root before checking kubectl v1.35.0.
After proof verification it rechecks the signed policy and all five retained
records. A changed record or withdrawn approval stops the check before kubectl.
Ask Operations to confirm the current selection. Never reinstate a withdrawn
approval from a local copy.
Keep the original files unchanged on refusal. Ask Operations to restore the
approved inputs or renew expired policy. A pass establishes no target access,
vacancy or permission to write. Keep the approved distribution in use.

For the [offline evidence check](go-preflight-assurance.md#recovery), use the
candidate only on private synthetic inputs. Stop after the first command.
The second command is a separate refusal probe in the offline test.

```text
perfeng-install preflight SESSION
perfeng-install preflight SESSION --fresh-target perfeng/test-disposable
```

The last successful Go check in both isolated sessions is retained preflight (retained-release).
The descriptor in its output identifies the signed fixture. Infrastructure
owns the next check, host vacancy, which the candidate refuses. Stop there.
Without the original receipt, no preflight result or host check is credited.
Operations must restore the original receipt before retrying preflight.
Migration and policy publication remain unavailable, including recovery.

Operations and Infrastructure supply these single values before invocation.
Use absolute paths with letters, digits, dot, underscore, slash or hyphen only.
Keep values private. Never evaluate substitutions or paste credentials.
The installer checks session custody, signed release identity and live enrollment
where applicable. A planned stage is a stop. A supported local check grants no
target authority. Use the generated handoff for every release-specific input.

| Symbol | Type | Authority | Stage | Argument |
| --- | --- | --- | --- | --- |
| OPERATIONS_ENV | path | Operations | distribution | verifier |
| INSTALLER_ARCHIVE | path | Deploy | distribution | source |
| INSTALL_ENV | path | Operations | setup,acquisition,reader,root,sync,inputs,database,foundations,cold,preparation,ledger,access,report | venv,python,launcher |
| INSTALLER_FILES | path | Operations | distribution,setup | requirements,wheel |
| CHECKOUT_SESSION | record | Operations | distribution,acquisition,reader,root,sync,inputs,database,foundations,cold,preparation,ledger,access,report | session |
| DESCRIPTOR_DIGEST | digest | Operations | distribution,acquisition | digest |
| INPUT_STAGE | stage | Operations | inputs | --stage |
| CHECKOUT_TARGET | target | Infrastructure | acquisition | --fresh-target |
| WORKLOAD_WRITER | kubeconfig | Infrastructure | access | --live-writer |
| PERFENG_SOPS | path | Infrastructure | acquisition,foundations | SOPS environment |
| KIND_REGISTRATIONS | path | Infrastructure | acquisition | registry environment |

## distribution — Acquire the approved installer

- Prerequisites: Independent Operations enrollment, selected descriptor and a trusted verifier environment.
- Authority: Deploy retains the candidate. Operations independently selects the release and exact installer files.
- Action: Supported verify-installer
- Expect: A new private directory and a receipt identifying the descriptor, revision, approval commit, policy version and four SHA-256 digests.
- Stop/resume: Stop on refusal. Preserve the last verified selection and obtain current approval before repeating into a new directory.

Start the #443 operator clock before acquisition. Obtain this initial
instruction and the previously provisioned verifier at `$OPERATIONS_ENV`
directly from Operations through the trusted enrollment channel. Never use
the downloaded book, Python environment, keys or checksums as the source
of these instructions. Without independent enrollment, stop before setup.

Operations supplies the selected `sha256:<hex>` descriptor, a private
mode-0700 session and its enrollment directory with the trusted
`enrollment.json`, current signed `policy.dsse.json` and synchronized
`approvals/` Git mirror. Use the enrolled version floor and trusted clock.
The signed policy pins the commit containing both the descriptor approval
and the exact installer selection. Deploy supplies the unmodified extracted
`installer-sha256-<hex>` artifact as `$INSTALLER_ARCHIVE`. Choose a new
`$INSTALLER_FILES` path under a private parent outside that directory.
Keep all private inputs and credentials out of the artifact.

```sh
"$OPERATIONS_ENV/bin/python" -I -m handoff.distribution "$CHECKOUT_SESSION" "$DESCRIPTOR_DIGEST" "$INSTALLER_ARCHIVE" "$INSTALLER_FILES"
```

On exit 2, check the four arguments in order (session, descriptor, archive,
destination) and retry. Verification has not started. Keep argument values
out of support logs.

Require success and the selected descriptor. Only now open the verified
`installer-runbook.md` and `mechanism-review.md` under `$INSTALLER_FILES`.
Compare the revision and hashes with `installer-selection.json`. Review
pending decisions and expiry dates with Operations before proceeding.
Keep this receipt and all five files for rollback identification. A matching
version or help screen proves nothing about the bytes. On mismatch, missing
approval or stale policy, quarantine the download and have Operations
restore the current selection. Reacquire into a fresh directory even for
rollback. Never lower the policy floor or reuse a partial copy.

## setup — Prepare the installer on Linux amd64

- Prerequisites: Reviewed distribution, private session and approved toolchain.
- Authority: Operations approves the build and paths.
- Action: Supported setup
- Expect: One isolated environment with the reviewed wheel.
- Stop/resume: Restore the matching files before retrying the failed step.

Use the verified
`perfeng-handoff` 0.2.0 wheel, `installer-requirements.txt` and this book from
the same reviewed build. The build exports the hashed runtime requirements
from `uv.lock` alongside the wheel. Keep the verified directory private and unchanged.
Use the same session and descriptor throughout. Use a new `$INSTALL_ENV` path outside
the Deploy source tree and uv 0.13.7 with CPython 3.12.

```sh
uv venv --python 3.12 "$INSTALL_ENV"
uv pip install --python "$INSTALL_ENV/bin/python" --require-hashes -r "$INSTALLER_FILES/installer-requirements.txt"
uv pip install --python "$INSTALL_ENV/bin/python" --no-deps "$INSTALLER_FILES/perfeng_handoff-0.2.0-py3-none-any.whl"
```

CI verifies the Linux x86-64 uv 0.13.7 archive before extraction. Use the
Operations-reviewed tool on the laptop. Stop on any hash mismatch and obtain
the reviewed distribution before retrying. Keep dependency hash checks enabled.

Dependency installation needs access to the package index unless the reviewed
packages are already cached. If setup fails, restore access or obtain the matching
wheel and requirements from Operations, then resume at the failed command.

## acquisition — Acquire and check before reservation

- Prerequisites: Installed wheel, public access and current enrollment.
- Authority: Operations selects the digest. Infrastructure provides the target and registry.
- Action: Supported acquire-approved vacancy
- Expect: Verified receipt and vacancy for this target.
- Stop/resume: Keep the receipt. Resolve refusal with its owner before repeating the same check.

A checkout signing approval can come from the dispatcher. It grants no
installer acceptance. Operations must supply a current enrollment and
separate installation approval. Hold any new signing pending the Operations
decision on the 9 January 2027 exception. Do not extend it from this book.

Operations places `enrollment.json`, the current signed `policy.dsse.json`, the
approval Git object store `approvals/`, the trusted root `trusted-root.json`
and pinned executable `cosign-linux-amd64` in `$CHECKOUT_SESSION/enrollment`.
The session starts without an acquisition receipt. Acquisition reads the
reviewed public registry by digest, verifies the signed policy and approval,
and checks the retained OCI closure and provenance with the enrolled verifier.
It needs public registry access and Git installed at `/usr/bin/git`. It uses
no private image reader credential. A verified result commits the layout, receipt and proof together
under `$CHECKOUT_SESSION/anonymous`.

```sh
"$INSTALL_ENV/bin/perfeng-install" acquire-approved "$CHECKOUT_SESSION" "$DESCRIPTOR_DIGEST" --anonymous
```

Before Infrastructure reserves anything, have it supply the private,
nonempty, user-owned mode-0600 (at most 8192 bytes) `enrollment/control-plane-image-reader` file
in the session, the shared private `KIND_REGISTRATIONS` directory, and the
`$CHECKOUT_TARGET` key of the form `perfeng/<name>-disposable`.
Set `KIND_REGISTRATIONS` to the Infrastructure-provided absolute directory.
**Local requirements before reservation**

Use a Linux x86-64 laptop. Start each shell with the same private session,
descriptor, verified installer and environment. Use only Infrastructure's
reviewed executable directories on PATH. Keep the download and working
directory off PATH. Obtain missing tools through the named custodian.
Never install tools from the candidate or use a test override.

* Operations supplies CPython 3.12 and the reviewed Astral uv 0.13.7 release for setup. It provisions the approved Sigstore Cosign 3.0.2 Linux amd64 executable in enrollment. Acquisition and preflight verify its pin and the signed release with the local approval mirror.
* Infrastructure supplies Git 2 at /usr/bin/git and on PATH, GNU Bash 5, jq 1.x, util-linux flock 2.x and OpenSSL 3 from approved Linux packages. Use curl 7.55.0 or later with HTTP, HTTPS, SSL and UnixSockets for local metadata and TLS dispatch. Infrastructure stages the Database-approved PostgreSQL 17 client package for psql. The probe reads versions without connecting to a database.
* Infrastructure stages the official OpenTofu 1.13.10 release, Docker CLI and local Linux Engine at /var/run/docker.sock, and Kubernetes kubectl v1.35.0 for Linux amd64. Require SHA-256 `a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989`.
* Infrastructure stages `sops-v3.13.3.linux.amd64` from the getsops/sops v3.13.3 release. Set PERFENG_SOPS to its absolute readable executable path in every shell. Require SHA-256 `e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b`. Preflight hashes the file without opening any key or decrypting a package. Delivery checks the pin again. This route uses built-in age support.
* No source checkout, build tools, test configuration, provider installation or developer credentials are needed for this check. Infrastructure owns the later locked reservation and provider tools.

**One private session**

Operations creates the user-owned CHECKOUT_SESSION directory before distribution.
Use mode 0700 for private directories and executable tools, 0600 for private
data files including kubeconfigs. Keep the Git mirror and retained release
intact under private parents. Keep the verified distribution, Python environments
and shared registration directory separate. The following paths are relative
to the same session root. Add later inputs only at their authorized stage.

* `enrollment/` — Operations provisions the JSON records, signed envelopes, Git mirror, trust root and Cosign listed above. Infrastructure adds the private reader JSON before vacancy. Keep enrollment independent of writers.
* `anonymous/` — Acquisition commits the OCI layout, JSON receipt, approval and membership proof together. Preserve these bytes for reopen and rollback.
* `workloads/registration.json` — After reservation Infrastructure supplies the target UID, context and path to the read-only observer kubeconfig. Infrastructure binds its registration under `enrollment/first-create/` and supplies `activation/saved.tfplan` as the original binary plan. Preserve both.
* `activation/` — Operations records phase approval in `enrollment/activation.json`. Infrastructure supplies create.json and sync.json with separate creator.kubeconfig and sync.kubeconfig only for the corresponding approved transition.
* `evidence/` — Stage owners supply signed assertions and audit records as due. Preserve the originals alongside later observations.
* `database/` — Database supplies the scoped writer kubeconfig, PEM chain, key, CA and password before delivery, then preparation.pgpass for the approved loopback forward. Preserve receipts even when empty.
* `foundations/` — Preserve each exclusive Application attempt and readiness.json. Storage supplies package ciphertext and package.jwt. Its delivery identity belongs in `enrollment/first-create/operator.age`. Infrastructure supplies storage.kubeconfig and sync.kubeconfig against Operations' `enrollment/foundations.json`.
* `preparation/` — Infrastructure supplies each STEP.kubeconfig after the separate Database grant. Operations supplies the preparation, destination and later migration enrollment JSON. Keep the attempt, claims, original UIDs and observation records together.
* `ci-run/` — The authorized submitter retains the intent and acceptance JSON. The named reader and Control Plane retain the downloaded original and independent artifacts JSON for the same ID.

One person may perform separately granted operator, delivery and reader duties.
Use distinct principals and grants for observation, creation, sync, each writer
and Run submission. A writer cannot supply its own independent evidence or
approval. Keep the Storage recovery identity with the independent observer.
Operations approves each scope and Infrastructure withdraws temporary grants
after use. Respect the earlier of signed expiry and withdrawal. On expiry
stop and ask the issuer to renew against the original attempt. Never extend
a token, copy a writer grant to another phase or repeat an uncertain write.

Keep the approved distribution, selection and release evidence for at least
180 days from approval. Keep the private session through reconciliation and
owner-directed recovery. Preserve receipts and audit history under owner
retention rules. Revoke spent access separately and keep secrets out of
source control, reports and rollback archives.

On `checkout-host`, have the named custodian restore the stated prerequisite.
Open a fresh shell, restore the approved paths and environment and repeat
this same preflight on the original session. Never clear a reservation.
Stop if the installation, reader file or enrollment cannot be restored.

```sh
"$INSTALL_ENV/bin/perfeng-install" preflight "$CHECKOUT_SESSION" --fresh-target "$CHECKOUT_TARGET"
```

Expect JSON with the verified descriptor, target and `"checked":"vacancy"`.
The `deferred` list names checks still owed. Infrastructure must verify
private image access before reservation. Target identity, scoped grants,
worker pull and Database login need the registered target and their owners.
Operations and Infrastructure must enroll Gateway trust and authorize a
named reader on an approved browser before Console access. Do not fetch
credentials, open a browser, probe a target or infer any of these results
from vacancy.

This check reruns offline receipt, approval, layout and proof verification.
It checks local tooling, registration vacancy, local Docker API access,
kind node absence, Docker port mappings and availability of loopback port 18459.
It checks the presence and file permissions of the private reader enrollment
without reading its contents. The reader and cold stages verify
remote digest access and the separate worker pull. Infrastructure rechecks vacancy
under the provider lock before any separately authorized reservation.

Check the signed policy again on either restored copy. Stop at expiry or
24 hours from issuance, whichever comes first. If the release or builder
was withdrawn or the enrolled minimum version cannot be established, stop
and ask Operations for current enrollment and policy. Never restore the
version floor from the release or treat a file copy as a renewal.

A registry download alone cannot confirm the approved proof and package
set. If a redirect, size or digest check fails, keep the destination
uncommitted. Never copy individual blobs or a partial archive into the
session to bypass verification.

If acquisition refuses, Operations restores current signed inputs, the pinned
verifier or public connectivity. Repeat acquisition with the same digest in a
fresh process. An existing valid result is reverified locally and retained.
A damaged result requires Operations to preserve it and provide a fresh private
session. If preflight refuses, the named owner restores the local prerequisite
or confirms a different authorized disposable target. Repeat preflight.
Keep the JSON and timing record in the private session. Record measured elapsed
time per command and leave unmeasured operator time blank.



Use the verified `mechanism-review.md` for the selected descriptor and
revision. Expand the operator stages and match the action to its stable ID.
Scope and disposition alone do not prove an installed command is available.
An excluded command has no installed route. A runtime refusal means a
reachable command stopped at a specific check. Neither grants authority.
Run reads with a bound intent but no acceptance stop for reconciliation.
Workload access reviews permissions only. Foundation sync cannot be used
to request workload sync, namespace retry or Console upgrade. Storage
delivery can spend the approved claim once. A spent claim stops replay.
It cannot prove drain, authorize transfer or issue a recovery verdict.
For an applicable expired exception, stop and refer the ID to the listed owner.
The retained expiry result covers installer bootstrap only. Operations checks
all additional applicable IDs and supplies independent evidence under #73. A green PR check grants no deployment authority.

## reader — Verify private image access

- Prerequisites: Vacancy and scoped reader enrollment.
- Authority: Infrastructure approves package Read.
- Action: Supported image-reader
- Expect: Authenticated access to the selected digest.
- Stop/resume: File presence alone is insufficient. Restore Read and recheck before reservation.

Infrastructure supplies the reader file above as a private JSON object with
only username and token strings for a dedicated package reader. Never pass
these values on the command line. Require the vacancy and image-reader results
for the same approved descriptor before reservation.

```sh
"$INSTALL_ENV/bin/perfeng-install" preflight "$CHECKOUT_SESSION" --image-reader
```

Expect the shared migration and Control Plane digest after a fresh GHCR
challenge, scoped pull and exact manifest hash check. No local image or
workstation login counts. Retry in this session after Infrastructure restores
package Read or connectivity. Escalate a pin mismatch to Deploy.

**Request Infrastructure enrollment**

Send Infrastructure the private session reference and selected target through
the approved channel. Point to the original anonymous/receipt.json and the
installer's vacancy.json and image-reader.json in this session. Keep those
exact bytes. Never send the reader token or reconstruct a result. Both checks
must pass on the receipt descriptor. The reader image must match the migration
and Control Plane image in that release. A changed result stops enrollment.

Ask Infrastructure to confirm vacancy under the provider lock, review the
saved OpenTofu plan with Operations, and obtain separate authority before
reservation or apply. Infrastructure must return the actual applied binary
at activation/saved.tfplan and independently confirm its SHA-256 from the
apply record. A name, UID, new plan or digest computed only from the copy
cannot establish application. If that confirmation is missing, stop here.

Infrastructure supplies workloads/registration.json with schemaVersion 1,
context, kubeSystemUid and absolute kubeconfig path for the read-only
stage-observer in perf-platform. Under enrollment/first-create/ supply
the matching UID.json Infrastructure record with target, clusterName,
context, kubeSystemUid and qualification consumer and auditPolicySha256.
Use the actual kube-system UID in place of UID. Supply UID.cluster.json
with the enrolled server and certificate-authority-data. Infrastructure
installs the root-only AppProject and admission hold with direct sync denied.

Operations independently checks these records and supplies
enrollment/activation.json with descriptor, targetUid, observerUid,
projectUid, phase root, the approved project spec, creatorUid and syncUid.
Include registrationSha256 over UID.json, appliedPlanSha256 over the
confirmed plan, vacancySha256 and image-readerSha256 over the two local
results. Use lowercase SHA-256 hex over complete files. Keep this review
independent of the installer and writer. Do not have a writer fill in
missing fields. Restore missing originals with the owners before continuing.

## root — Compare the enrolled project and create the held root

- Prerequisites: Infrastructure approved and applied the saved plan and enrolled the root-only project, observer and admission hold in this private session.
- Authority: Infrastructure owns the profile. Operations reviews one separate root create.
- Action: Supported compare-project preview-root create-root
- Expect: The project matches, then one original root UID with sync held.
- Stop/resume: Stop on drift or a foreign UID. Repeat the authorized create to observe the original effect after a lost reply. Never switch sessions to retry.

Check the enrolled project before requesting any write. Plan approval grants
no authority to create the root.

```sh
"$INSTALL_ENV/bin/perfeng-install" compare-project "$CHECKOUT_SESSION"
```

Review the three desired scopes and compare the approved and observed
project with the root scope. Preview only if `matches` is true and `phase`
is `root`. Otherwise stop and have Infrastructure reconcile the project.

```sh
"$INSTALL_ENV/bin/perfeng-install" preview-root "$CHECKOUT_SESSION"
```

**Before the first write**

For #8 require Storage and Operations to accept the reviewed SeaweedFS
4.58 digest and scoped grants for this descriptor and target, with
foundation sync held. Reject 4.45. If the owner decision or independent
recovery arrangement is unavailable, stop before requesting create.
The #170 first delivery covers only the approved initial server input.
It does not settle rotation, emergency cutover, revocation, drain or
production authority. Live T2 still requires the root sync and applicable
#20 verdict. Synthetic owner records are for offline checks only.

Have Operations approve this exact preview. Wait for Infrastructure to
install the reviewed replacement policy and scoped creator grant and supply
`activation/create.json` and `activation/creator.kubeconfig` in this session.
Only then create the held root.

```sh
"$INSTALL_ENV/bin/perfeng-install" create-root "$CHECKOUT_SESSION"
```

Require independent readback of the original `rootUid` and creator owner
reference with `sync` held. After a lost reply, preserve this session. Have
Operations reconcile missing or foreign identity. If the root is absent,
stop and recheck current authorization and the continuous guard before any
retry. To recover an existing approved root, repeat only `create-root` in a
fresh process and require `submission` to be `none`.

## sync — Review the graph and sync the original root

- Prerequisites: Same root, retained create policy, current root evidence and enrolled sync identity.
- Authority: Operations approves this exact graph separately. Infrastructure installs only the reviewed admission changes and sync grant.
- Action: Supported preview-root-sync sync-root
- Expect: One successful operation on the same UID, its owned namespaces and child Applications, with foundation and workload sync held.
- Stop/resume: Confirm the original operation before repeating the authorized sync. Hold on any mismatch. Never submit preparation from this stage.

Check the original root UID and confirm that sync is still held before
previewing the graph.

```sh
"$INSTALL_ENV/bin/perfeng-install" preview-root-sync "$CHECKOUT_SESSION"
```

Compare the preview with the original root UID and reviewed graph. Stop
until Operations approves this sync and Infrastructure installs the reviewed
policies and scoped grant. Require `activation/sync.json` and
`activation/sync.kubeconfig` in the same session. Keep direct sync denied.

```sh
"$INSTALL_ENV/bin/perfeng-install" sync-root "$CHECKOUT_SESSION"
```

After interruption, have Operations confirm the original operation on the
same root UID. If it is absent or uncertain, stop. A repeat can submit a
sync when no operation is recorded. To recover a known operation, repeat
only `sync-root` with the same approval and session. Require `submission`
to be `none`, a successful operation and the owned members with foundation
sync held. Infrastructure withdraws temporary grants after recovery.

## inputs — Verify due inputs

- Prerequisites: Owned namespaces and generated handoff.
- Authority: Database approves PostgreSQL. Storage and Operations approve delivery and independent recovery.
- Action: Supported stage-inputs
- Expect: Every due input has matching owner, UID and version evidence.
- Stop/resume: Observe uncertain writes. Hold on missing evidence or ambiguous ownership.

Keep activation/root-members.json from successful sync. The installer
compares its original root UID, operation, start time and member UIDs
with the live graph. Missing, foreign or replaced members stop the worklist
and foundation writes. Ask Infrastructure to reconcile the original operation.
Never recreate a checkpoint by hand or adopt a replacement by name.

Use the same private session and scoped stage observer. Set INPUT_STAGE to
foundations for Database delivery and later to preparation for the Jobs.
Charge this shared command once to each stage, including a blocked result.
For later stages select the corresponding approved stage.

```sh
"$INSTALL_ENV/bin/perfeng-install" preflight "$CHECKOUT_SESSION" --stage "$INPUT_STAGE"
```

Check rootUid and members against the sync result for foundations.
Read deliveryCounts by first delivery stage. Each requirement gives its role,
procedure, key or whole-object contract, consumers and deadline. Generated means
the owner generates and retains the material once. External means the owner
supplies approved material. For controller output check readiness independently.
One operator can hold several roles. Keep the corresponding keys and grants separate.

A blocked plan exits 1. Follow the row action and resume advice. For each digest
in refresh, have the named owner verify the consumer against the current object
and supply a fresh signed assertion in the existing evidence directory. Keep
verified assertions intact. The delivery commands below return their own
observations. The consuming commands recheck evidence before dispatch.
On interruption use this read-only diagnostic for recovery. A write reply
alone proves neither readiness nor ownership. Require current eligibility
and separate authorization for each consumer.

## storage — Qualify storage delivery

- Prerequisites: Fixed release, supported server pin, independent recovery and enrolled namespaces.
- Authority: Storage and Operations approve one operator, both routine interruptions, emergency cutover, Argo hold and continued containment.
- Action: Planned [#8](https://github.com/stanimirivanov/perfeng-deploy/issues/8)
- Expect: Exact baseline read, denied reader write and selective revocation through the same Service.
- Stop/resume: Stop before outage without verified recovery. Maintain containment on ambiguity or deadline failure until Operations authorizes release.

The SOPS and age candidate remains under evaluation. Storage must authenticate
the encrypted version, target, descriptor, destination and recipients before
decryption. Stop on expired authority or a different selection, including
during recovery. Preserve the running credentials and the last verified copy.
A previous release must support the current grants. Never restore a retired
credential to make rollback work. Keep foundation sync held.

If delivery stops after a possible write, preserve the original attempt.
Use independent readback. An absent object or an expired writer grant cannot
prove that no effect occurred. Keep both writers disabled until Operations
verifies denial and drain and the independent owner resolves the attempt.
Stop if that owner or the original evidence is unavailable. The offline
recovery model grants no permission to submit, rotate or transfer.

Reject SeaweedFS 4.45. Require the reviewed 4.58 digest and Storage
acceptance of the exact server and grants before enrolled use. Do not provision from fixtures. For #8 require an approved
maintenance window covering both interruptions, emergency access, Argo hold
and containment. Verify the recovery path before any outage. Keep the
descriptor and volume fixed. Require exact policy bytes and genuine reader
write denial. On failed revocation maintain containment until Operations
authorizes release. Preserve independent evidence before cleanup.

## database — Deliver PostgreSQL inputs

- Prerequisites: An absent row for each first create, an enrolled disposable observer and a separate Database writer under named admission and metadata audit.
- Authority: Database authorizes each first create separately. Never authorize a retry from absence alone.
- Action: Supported deliver-postgres-tls deliver-postgres-password
- Expect: One immutable Secret per call with a matching private readback and a UID and version receipt.
- Stop/resume: Preserve the session. On uncertainty, stop and reconcile audit and ownership before any new attempt.

Infrastructure binds the db-writer ServiceAccount UID in enrollment/database-writer.uid.
Database supplies database/writer.kubeconfig and the private files ca.crt,
tls.crt, tls.key and password under database in the same private session.
Use the approved service chain and existing password. OpenSSL checks the
chain and server name. Keep `database/tls.receipt` and
`database/password.receipt`, including empty files. After an uncertain create,
use the read-only inputs diagnostic to observe the original UID and version. Have Database
reconcile the receipt, ownership and audit before any further attempt.
Never switch sessions to repeat a create.

The isolated #130 test covers only the first synthetic Secret. Before a grant,
require the target namespace to deny a server-side dry run under the current
attempt. A policy generation alone cannot establish that the binding is active.
If the control persists an object, withdraw the grant and hold sync. Preserve
the original audit stream. Never retry against the affected namespace. A qualification
result cannot authorize the installed writer.

The routine Database calls are the foundations worklist above, TLS delivery
and password delivery. Each delivery compares a private Secret GET with
the create response, saves the exclusive receipt and returns a value-free
observer row for that UID and version. Database checks the private contents,
audit and consumers, then supplies the signed assertion for that row in
evidence/ using its requirement digest. Wait for this separate decision.

Skip a verified TLS row. Deliver TLS only if the inputs stage shows the
row is absent and Database authorizes this first create on the enrolled
disposable target.

```sh
"$INSTALL_ENV/bin/perfeng-install" deliver-postgres-tls "$CHECKOUT_SESSION"
```

Compare the returned TLS UID and version with the receipt and have Database
attest the row. Stop unless TLS is verified. Skip a
verified password row. Deliver the password only if its row is absent
and Database separately authorizes this first create.

```sh
"$INSTALL_ENV/bin/perfeng-install" deliver-postgres-password "$CHECKOUT_SESSION"
```

Compare the returned password UID and version with the receipt and have
Database attest that row. Password delivery requires a current signed TLS
row matching the local TLS receipt when one exists. The next foundation
sync checks both current assertions. A missing observer row or receipt requires owner reconciliation.
Never repeat delivery to obtain a missing readback.

## foundations — Deliver and sync foundations

- Prerequisites: Verified worklist and the scoped writer. Require fresh evidence for every due input and Infrastructure approval of the foundations AppProject before sync.
- Authority: Operations approves the current diff.
- Action: Supported deliver-seaweedfs sync-postgres sync-seaweedfs
- Expect: PostgreSQL and SeaweedFS Ready on the same target.
- Stop/resume: Refresh all due evidence before each dispatch. Before either sync or recovery, the observer checks the enrolled project UID, foundations phase and exact release, approved and live scopes. On mismatch, stop and ask Infrastructure to reconcile the project and enrollment. Resume a completed sync only after checking the original Application UID, approved spec and revision, initiator, successful operation and health. Hold on ambiguity. Never replay a spent Secret attempt.

Storage supplies the signed SOPS package, its operator identity and the
approved attempt. Infrastructure binds each writer and Application UID
in the session. Keep the storage writer separate from the sync identity.
Deliver only for an absent server input with a fresh approved claim.
For an existing or uncertain object, skip delivery and have Storage observe
the original claim and object with its independent reader. Never submit to
discover an outcome.

Infrastructure binds the original Application UIDs from root sync, writer
UIDs and target in enrollment/foundations.json. Operations supplies
`syncAttempts` there before either sync. Map the two full Application
names in `applications` to distinct fresh canonical UUIDv4 strings, one
per approved attempt. Keep this enrollment unchanged on resume. These
identifiers do not grant permission to sync. Database supplies the
approved loopback forward, CA and administrator login described under
preparation. Operations supplies forwardPort here and the version 2
enrollment/migration-destination.json for that PostgreSQL service before
the final sync. The stage observer needs named StatefulSet reads. Stop
unless #8 permits the exact server and grants. Count delivery and both
syncs as the three routine foundation calls.

```sh
"$INSTALL_ENV/bin/perfeng-install" deliver-seaweedfs "$CHECKOUT_SESSION"
```

Wait for the independent owner to check the original audit, Secret UID,
version and private contents and issue the owner assertion. If the reply
was lost, use the same read-only observation. Never recreate the claim.
Require fresh evidence for all due inputs and the approved foundations
AppProject. Proceed only after Operations approves the PostgreSQL diff.

```sh
"$INSTALL_ENV/bin/perfeng-install" sync-postgres "$CHECKOUT_SESSION"
```

A `submitted` result can leave the original PostgreSQL operation pending.
Refresh the input evidence and recheck the foundations AppProject.
Continue only after Operations approves the SeaweedFS diff. The next
command waits for the original PostgreSQL sync to succeed and become
healthy before rechecking the inputs and project and issuing its own PATCH.

```sh
"$INSTALL_ENV/bin/perfeng-install" sync-seaweedfs "$CHECKOUT_SESSION"
```

The installer records a private exclusive attempt before each PATCH.
After an acknowledged submission the observer can follow that exact
operation. The final command shares six two-second pauses across both
Applications and both StatefulSet rollouts. Each pause permits one more
Application GET or a fresh readiness pass of at most nine GETs for the
released four-member graph. Allow at most 12 seconds of sleep and 54
extra GETs. Request time is additional. Each `kubectl` read has an
eight-second request timeout and a twelve-second process timeout.
Only a verified checkpoint establishes readiness.

If `kubectl` exits nonzero or times out during a PATCH, the observer
checks that Application once. An `unacknowledged` result requires
independent proof of the completed operation. Stop on unresolved reply
loss, failed sync, changed identity, unreadable evidence or wait expiry.
Do not start preparation. Retain the session and both attempts if issued.
Infrastructure must inspect the original Application and PATCH audit.
Keep a denied request blocked. Never resubmit to discover the outcome.
After interruption or reply loss, wait for Infrastructure to confirm the
original operation completed. Repeat only that sync in the original
session for readback. Expect `already complete` for a healthy completed
operation. Never clear an attempt to retry.

On `foundation-internal`, stop and retain the original session and attempt.
Contact Deploy with the command name, installer version and refusal code.
Keep private diagnostics local. The error gives no evidence of whether a
write succeeded. Do not resubmit. If a PATCH was attempted, Infrastructure
must still verify the original operation before readback.

The PATCH carries its UUID in Argo operation info as `foundation-attempt`.
Preserve the exact per-Application `.attempt` file. Infrastructure must
confirm the controller retains that operation and the first deployment
history entry (ID zero, approved revision and deployStartedAt matching
operationState.startedAt). This route requires new children with no prior
deployment history. Only the original request and independently observed
completion can qualify. A later sync by the same writer at the same revision
cannot substitute. If enrollment, attempt bytes or controller evidence are
missing, ambiguous or from an older installer, stop. Have Operations and
Infrastructure reconcile the original records. Never backfill an attempt
from current status or clear history to continue.

Require the final sync to return `readiness.ready` true. Preserve
foundations/readiness.json and readinessDigest together. Even an
`unacknowledged` response can carry verified readiness after successful
independent readback. Without the result, stop. The observer checks the
original root and both Applications, approved revisions, successful syncs,
tracking and both current Ready StatefulSets. Database verifies the
destination over hostname-verified PostgreSQL TLS with the enrolled CA.

On `database-observation`, retain the original session and both attempts.
Ask Database to reconcile the enrolled PostgreSQL service and client output.
Keep output and credentials private. Readiness is still unverified, so hold
preparation. Once Database restores valid UTF-8 output and Infrastructure
confirms the original operations, use the same final sync for readback in
the original session. Never clear or replace the attempts to resubmit.

The checkpoint records the descriptor, target UID, root UID, Application
and StatefulSet identities and destination without passwords or keys.
Each Application record includes the attempt UUID, controller start time
and history ID. Preparation rechecks these before sealing the Job claim.
Operations must reconcile missing or conflicting records before resuming.
Never construct a replacement checkpoint from names or copied UIDs.

## cold — Verify the worker pull before the first consuming Job

- Prerequisites: Enrolled observer, pull Secret, registered fresh worker and signed Infrastructure observation.
- Authority: Infrastructure separately authorizes and performs the pull. This check grants no permission.
- Action: Supported cold-worker
- Expect: A current cold-worker result with this target UID, Secret UID and selected image.
- Stop/resume: Hold the Job on missing or stale evidence. Have Infrastructure requalify the worker and retry in the same session.

The standalone check below is a diagnostic for troubleshooting only.
On the routine path both Job commands check this evidence internally.
Infrastructure supplies the observer registration, UID-bound enrollment,
worker record, enrolled owner keys and cold-worker JWT described in the
provider contract. Require a live uncached pull using only the named Secret.
A recorded transport, warm cache or laptop manifest read cannot qualify it.

```sh
"$INSTALL_ENV/bin/perfeng-install" preflight "$CHECKOUT_SESSION" --cold-worker
```

## preparation — Prepare roles and the Keycloak database

- Prerequisites: Both enrolled StatefulSets Ready, approved retained Jobs, current preparation assertions and cold worker evidence, PostgreSQL 17 client and independent Database connection.
- Authority: Database approves each attempt. Infrastructure enrolls the separate writers, guards and audit reader on a disposable target only.
- Action: Supported database-roles keycloak-database
- Expect: A verified original Job UID, descriptor, target UID and database destination for each step. Only the migration login can create in the application database. The Keycloak login owns its database.
- Stop/resume: On a pending result or a lost response, reconcile the original claim and wait for its signed audit witness. Repeat only that step for readback. Never authorize a replacement on absence or partial SQL results.

Charge the shared inputs command with INPUT_STAGE set to preparation,
then the two Job commands below. Database delivers the
approved CA, distinct migration and runtime passwords and separate Keycloak
password. Database signs the preparation assertions for both database
Secrets and the PostgreSQL CA ConfigMap. Storage and Operations must deliver and verify the separate
`perfeng-s3-auth` Secret before the preparation worklist can pass. Its
`access-key` and `secret-key` must match the bootstrap identity configured
by Storage. The bucket Job consumes them later. Never substitute the
foundation server Secret or its `s3.json` for the client credentials. The enrolled **Infrastructure and Operations** issuer
signs the registry Secret assertion. Infrastructure separately attests
the uncached worker pull. Neither assertion can substitute for the other.

Each owner verifies the delivered keys and signs the current object UID
and version for the selected release, target, stage and due consumers.
On `refresh-evidence`, ask the role named on that row to verify the
consumer privately and replace only its assertion. Keep the claim unspent
until all due inputs and the worker proof verify. Never use empty registry
data or substitute a laptop pull. This stage does not grant the installer
permission to provision missing owner inputs.

If the worker proof is missing or rejected, stop before dispatch. Have
Infrastructure check the enrolled worker UID, selected image digest and
registry Secret UID and version against the original cold pull. Restore
only matching evidence. If it cannot be recovered, keep the claim unspent
until Infrastructure independently verifies an authorized fresh cold pull.

Storage and roles must each use their own enrolled writer to test the original
ConfigMap UID, resource version and unspent state in the approved namespace
before setting the claim immutable. A refused patch stops that dispatch.
If a seal reply is lost or dispatch is uncertain, preserve the claim and
use independent readback only. Swapped bindings or a repeated login block
verification and the Keycloak step. Preserve the original Job and spent claim
while Database investigates. Preserve both original sync attempts on missing or
altered readiness and leave recovery to the responsible owners.

### Offline journey evidence

Offline journey stopping point. The last continuous success is database-roles.
The durable result is the original roles Job UID, sealed claim and audit witness.
The first gap is keycloak-database. Database and Infrastructure own the missing
handoff. Obtain separate approval and enroll the Keycloak claim, writer and guards
before continuing.

Continuous evidence. Both clean recorded sessions compare the foundation and
preparation worklists with the independently built release, including the whole
PostgreSQL password Secret and CA and migration password bindings for runtime
grants and schema qualification. They observe five preparation owner creates
and readbacks including the bucket credential, and an uncached pull against a
loopback registry. They check the original readiness file and returned digest
after the final sync and again around roles, which consumes that checkpoint.
The recorder counts conditional claim PATCH attempts separately from seals and
Storage POSTs, denials and creates separately from registry and Job requests.
It checks the authenticated Storage and roles POST against the enrolled writer,
exact API destination and namespace, approved request and original spent claim
before persisting the Secret or issuing a Job audit witness. It verifies the
original Job UID and witness, the administrator's PGPASSWORD and the distinct
MIGRATION_PASSWORD and RUNTIME_PASSWORD Secret bindings and simulated logins.

Isolated controls. A worklist mismatch stops evidence at the preceding handoff.
Deploy must reconcile the fixture with the release before repeating the check.
Empty claim patches stop before dispatch. A missing Storage authorization header
spends one seal and denies one POST with no Secret, sync or retry. Separate roles writer
denials spend one seal each without creating a Job or witness. Swapped or repeated
logins block roles verification and Keycloak. Missing or altered original readiness
stops at the foundation worklist before any preparation or roles claim or POST.
An actual early snapshot recovery invalidates this broken-predecessor control.
The installed process starts are measured independently of the routine trace.
After verified roles, two fresh processes recover the original effects on a
separate foundation snapshot without replay. Calls, reads and SQL probes for
recovery and controls are counted separately. The bucket, runtime grants and
schema qualification Jobs are unreached. These checks add no operator commands
and confer no live execution authority.

### Preparation enrollment

Operations binds enrollment/preparation.json to descriptor, targetUid,
readinessDigest (the returned SHA-256 of the exact readiness.json bytes),
forwardPort and the exact destination from enrollment/migration-destination.json
version 2. Operations consumes the result directly and checks the retained
digest before approving the attempt. The installer rechecks the digest,
live identities, readiness and destination before spending the claim. A
mismatch stops the Job. Have the responsible owner reconcile the original
evidence. Database supplies the loopback forward to the enrolled PostgreSQL
server, database/ca.crt and a private mode 0600 database/preparation.pgpass
for the administrator and three independent logins. Use the service hostname
and forwarded port in the password file. Keep all private files outside Git.

For each step name, enroll a separate object under that name with attempt
(canonical UUID), writerUid and claimUid. Supply preparation/STEP.kubeconfig
for the scoped writer only after the separate approval.

Infrastructure produces one read-only preview per step with the installed
handoff module and its locked publisher dependencies. In the owner environment
select database-roles or keycloak-database, then the session anonymous
directory and approved descriptor as positional arguments. Bind
`--checkout-enrollment` to enrollment/, `--registration` to
workloads/registration.json, `--attempt` to the corresponding enrolled UUID
and `--evidence` to evidence/. Never select submission or recovery.
Retain each private JSON result with the exact job, admission policies,
targetUid, descriptor, attempt, memberDigest, image and requestDigest.
Database reviews the Job and approves only that step and digest. Infrastructure
uses that result to enroll the matching native guards and mutable
STEP-dispatch claim with the preview fields except job and
admission, plus writerUid. Preserve named claim reads during recovery. The
stage observer needs named reads of the two StatefulSets, Jobs and guards.
The installer regenerates the request and compares the claim before sealing.
These two preview runs, grant decisions and independent audit deliveries
belong to the owners. Stop if the operator would need to perform them.
Do not enroll the second writer before the first verified result.

After an acknowledged create the installer waits up to two seconds for
the local witness, then performs one read-only verification of the sealed
claim, witness, current inputs, guards, original Job and logins. This is a
limit on polling, separate from transport timeouts. Missing evidence yields
job-audit and unfinished work yields job-pending. Neither permits a successor.
After a lost reply or pending result have Infrastructure reconcile the sealed
claim, original Job and witness. Only after resolution, reopen the same
session in a fresh shell and repeat the affected command for readback.

Keep the session private and writable. For each preparation or ledger
command the installer pins the enrolled observer once and gives each writer
a separate snapshot. Only static tokens with the enrolled endpoint and CA
are accepted. Temporary connection files start at mode 0600 in mode 0700
`perfeng-preparation-*` directories directly under the session. Changing
`TMPDIR` cannot relocate them. If storage fails, stop and ask Operations
to restore the same session.

The installer removes these directories on return, refusal or handled
interruption. After a forced stop or reboot, keep the session private.
Have Operations confirm the installer and its child processes have stopped
and remove only the abandoned temporary directories for that invocation.
Never print or attach their contents. Preserve the enrollment, claim,
original Job and audit evidence. Reconcile any uncertain send with
Infrastructure before resuming the same step.

Infrastructure independently matches the successful audit CREATE response to
the reviewed request and issues evidence/STEP.audit.jwt using the stage owner
profile for Infrastructure. Bind targetUid, descriptor, claimUid, requestDigest,
writerUid, job (fixed name), namespace, jobUid and the audit fields source
(audit.k8s.io/v1), stage (ResponseComplete), verb (create) and code (201).
A sealed claim without that witness holds. The Keycloak step rechecks the
roles Job and both logins without permission to resubmit the roles Job.
Retain the verified destination and release for migration.

The installer reads the original Job status before accepting either step
and again before migration preview. Require one integer success, one true
Complete condition, no conflicting conditions and no active, terminating,
failed or uncounted Pods. Keep the claim sealed and preserve the original
Job UID, status, logs and CREATE audit. Never submit a replacement.

For `job-pending`, wait for Infrastructure to confirm completion and repeat
the same command against the original claim. For `job-invalid` or
`job-failed`, stop. Infrastructure must reconcile the Job and audit.
Database must resolve possible partial effects before recovery can continue.

For `job-audit`, ask Infrastructure to restore the signed CREATE witness.
For `database-login`, ask Database to check TLS, login and privileges.
Repeat readback only after the owner has resolved the discrepancy.
If a claim seal is uncertain, stop and have Infrastructure reconcile the
claim and original audit before repeating either command.

Check the cold worker evidence and current preparation assertions. Start
only with the enrolled roles claim, guards and Database approval for the
`database-roles` attempt.

```sh
"$INSTALL_ENV/bin/perfeng-install" database-roles "$CHECKOUT_SESSION"
```

Infrastructure supplies `evidence/database-roles.audit.jwt` from the sealed
claim and audit. Require `verified` for the
original Job UID, destination and both logins. Stop until Database separately
approves the Keycloak attempt and Infrastructure confirms the separate
Keycloak claim, writer and guards.

```sh
"$INSTALL_ENV/bin/perfeng-install" keycloak-database "$CHECKOUT_SESSION"
```

Infrastructure supplies `evidence/keycloak-database.audit.jwt` from the
second claim and audit. Require `verified` for
the original Job UID, destination and Keycloak login before migration review.
If the claim or witness is uncertain, keep the step held and reconcile
the original attempt with Infrastructure and Database.

## ledger — Review the retained migration without submitting it

- Prerequisites: Both original preparation Jobs, audit witnesses, live database checks and the Database-signed expected ledger.
- Authority: Use the enrolled observer. Database independently verifies the selected migration sources and destination.
- Action: Supported preview-migration observe-migration
- Expect: A private exact request preview. Observation stops at the attribution hold even with matching evidence.
- Stop/resume: Keep the same session and attempt. Never submit the preview or start schema qualification from this result.

Both commands recheck the two earlier Jobs without submitting them.
Keep output private. Use the same session and follow the preparation cleanup
steps after a forced stop. A recovered connection grants no authority to
submit a migration.

Require both verified preparation Jobs and the Database-signed expected
ledger. Preview for review only. Never submit the request.

```sh
"$INSTALL_ENV/bin/perfeng-install" preview-migration "$CHECKOUT_SESSION"
```

Give Database the complete private preview through the approved channel.
For independent review, retain the original request bytes and the enrolled
destination, signed inventory and owner keys together. A digest alone cannot
support the comparison. The unsigned Database fragment cannot authorize
submission or stand in for the signed observation. Keep Operations enrollment
outside the evidence capture. If either Database signature is missing or
expired, ask Database to review the original records before resuming.

Stop here if there is no existing migration Job. Submission remains held
pending native admission evidence under #120 and the Deploy decision
under #121. An absent Job never authorizes a retry.
Observe only the existing Job for this same attempt. Require
`enrollment/migration-authorization.json` and the independently signed
`evidence/migration-observation.json` in the same private session.

```sh
"$INSTALL_ENV/bin/perfeng-install" observe-migration "$CHECKOUT_SESSION"
```

On refusal, preserve the original claim and Job. After the owners resolve
the discrepancy, repeat only `observe-migration` in this session against
the same attempt. Never recreate the Job to obtain evidence.

Ask Infrastructure for the original Pod CREATE response and runtime Pod
record, including both specs and the runtime container status. If the
container name, image, command or arguments conflict with the approved Job,
or either spec is missing, stop. Reconcile the original records without
reconstructing a spec from the Job or creating another Pod.

Keep the complete private node execution trace. If a second executable
uses the migration PID, the start time differs or events are missing,
stop. Ask Infrastructure to reconcile the original trace with the container
PID and clock measurements. Never filter conflicting events out of replay.

Infrastructure must retain the complete private TCP capture and the original
Pod interface binding. Do not filter by the signed connection. If another
connection, a reset or a capture gap makes ownership uncertain, stop and
reconcile the original evidence with Infrastructure and Database.

Database must retain the complete private PostgreSQL logs for the capture
interval, including rotations. Filtering by the claimed session can hide a
second connection on the same Pod socket. If the records conflict, stop and
ask Database and Infrastructure to reconcile the original connection.
Never repeat a migration to regenerate evidence.

Use the registered static reader without Kubernetes impersonation. If the
context, API endpoint, CA or credential changes during an attempt, stop.
Ask Infrastructure to verify the original cluster UID and enrolled connection
before resuming read-only observation. A configuration change does not
authorize another create.

On `migration-hold`, do not resubmit. An absent Job can hide a committed
effect. Keep the claim spent. Ask Infrastructure to reconcile the original
claim and Job audit records, confirm writer withdrawal and check controller
drain. Ask Database to verify the transaction independently. Resume only
read-only observation of the original attempt. Any new attempt requires a
resolved outcome and fresh authority. Submission remains gated.

If the signed scope, Job UID or CREATE audit differs, stop. Ask Infrastructure
and Database to compare the original successful CREATE event with the retained
request digest, attempt and creator identity. Recover missing audit fields
from the original event before signing again. A matching audit cannot show
which Pod committed the database rows.

If the Job is unreadable, completion is unverified or status changes, stop.
Ask Infrastructure to compare both original Job responses. Check for the
same UID and status, including the integer `1` in `status.succeeded`.
Check that `status.active`, `status.terminating` and `status.failed` are
each absent or the integer `0`. If present, `status.uncountedTerminatedPods`
must be an empty object or contain only empty `succeeded` or `failed` lists.
If any count is nonzero, a Pod UID is pending or the status is malformed,
stop. Retain the original response and ask Infrastructure to reconcile
the Pod UIDs and counters. During offline replay, keep the hold even if
the pending UID matches the original Pod and the failure count is zero.
Keep the claim spent and do not resubmit.

Require one `Complete=True` and no duplicate condition types. If present,
`Failed`, `FailureTarget` and `Suspended` must be `False`, and
`SuccessCriteriaMet` must be `True`. Preserve conflicting records for
Infrastructure to review. Never select one of several completion entries.
Never convert `true`, `1.0` or `"1"` to a success count. If offline replay
refuses the recorded status, retain it with the signed observation for
Infrastructure and Database. Keep the claim spent and do not resubmit.

If Pod ownership or the Pod create audit differs, ask Infrastructure and
Database to reconcile the original Job UID, Pod owner reference and returned
Pod UID with the separate Pod CREATE event. Check the controller identity
against Operations enrollment, rule out impersonation and verify event order.
Keep the claim spent. Never substitute a later Pod or resubmit the Job.

If the mounted PostgreSQL CA check fails, stop. Ask Infrastructure to
match the Pod UID to the CREATE response, the CA path to the reviewed Job
and the measured digest to enrollment.
Compare both Pod volume definitions with the retained Job. Reconcile
the path, digest and original measurement and continuity timestamps in
Infrastructure’s private `mount.json` with Database’s signed record.
Never reconstruct missing fields from the signature. Check process start
and socket opening with Database. Require evidence that the same bytes remained mounted through
the full TLS authorization millisecond. A later measurement cannot fill
a gap. Keep the claim spent and do not resubmit.

If the PostgreSQL session check fails, ask Database to compare the original
TLS authorization and completed ledger INSERT. Both signed records must
identify the same session, client address and port, with increasing log line
numbers. Recover missing fields from the original logs before signing again.

If either database snapshot differs, stop. Ask Database to check the
original pre-run and post-run records separately against the enrolled
system identifier, database name, database OID and server IP. Check for
an integer OID and a bare IP or full host prefix (`/32` or `/128`). Never
coerce the OID or strip an unexpected prefix to pass the check. Confirm
both reads used read-only TLS sessions. Never fill gaps from the signed
destination or a later query. Keep the claim spent and do not resubmit.

If Database cannot verify a PostgreSQL log time, stop before signing.
Recover the original UTC authorization and every INSERT record, including
intermediate INSERTs. Each log time must have exactly three fractional
digits, as in `2026-01-01 10:00:01.000 UTC`. Never alter the precision of
the logs, socket observations or ledger rows. Do not retry the Job.

If the PostgreSQL socket check fails, stop. Ask Infrastructure and Database
to compare the recorded socket’s Pod UID with the Pod CREATE response and
mounted CA record. Recover a missing or malformed UID from the original
capture. Never trim, convert or substitute it. Compare the original Pod IP
and client port with both server records.
Check the destination against enrollment and reconcile the opening and
closure times with the Job, INSERT, row times and post-run snapshot.
If Database preparation, recovery or offline replay reports a loss of
precision, stop before signing or crediting the Job. Retain the capture,
any signed observation, original TCP and execution traces and clock samples.
Ask Infrastructure and Database to check for nonzero digits beyond six
fractional places. Never round or truncate an event time to make it match.
Reject a row before opening or at or after closure. The post-run snapshot
must cover both socket closure and the end of the last INSERT millisecond.
Keep the claim spent. Never substitute another connection or retry the Job.

If either Job timestamp omits seconds, includes a nonzero fraction or
lacks a timezone, stop. Ask Infrastructure to check the retained Job status.
During offline replay, stop if start follows completion or advancing
either timestamp by one second would exceed the supported range.
Do not round a fractional second or fill in missing seconds. Preserve
the original evidence, keep the claim spent and never resubmit the Job.

If the post-run observation predates Job completion, stop. Ask Database
and Infrastructure to reconcile the signed snapshot time, retained Job
completion and clock alignment. Confirm that Database observed Job success
before taking the snapshot, including when both times share a second.
Preserve the original times and keep the claim spent. Do not retry the Job.

If the transaction check fails, ask Database to reconcile the signed pre-run
and post-run snapshot bounds with the committed transaction, the logged
INSERT and every ledger row. Keep the original evidence. Missing or mixed
transaction IDs require investigation, even when every checksum matches.

If observation reaches the attribution hold, the signed ledger, Job, Pod,
mounted CA and socket checks passed. The installer cannot establish which writer
committed the rows. A competing writer can commit the expected rows while the
original Job succeeds without writing. Even a successful admission replay
cannot resolve that question. Keep the claim spent and wait for
Deploy attribution review. Neither outcome produces a checkpoint.

## migration — Apply database migrations

- Prerequisites: Prepared roles, enrolled database and exact retained migration Job.
- Authority: Database approves the single writer and independent observer.
- Action: Planned [#172](https://github.com/stanimirivanov/perfeng-deploy/issues/172)
- Expect: Committed migrations attributable to the original Job and database.
- Stop/resume: Keep submission gated pending native admission evidence. On uncertain admission, grant withdrawal or drain, stop dispatch and reconcile the original UID and transaction. Never retry an uncertain create.

Keep the disposable admission rehearsal separate from installation. Even
target reads require approval. Compare the independent approval with the
captured target and time window. Require evidence that every approved API
replica allowed the original writer before withdrawal and refused it afterward.
An offline comparison cannot authorize a create.

## runtime — Verify schema, runtime grants, images and bucket

- Prerequisites: Attributed migration, scoped storage and retained preparation inputs.
- Authority: Database and Storage approve their effects. Operations verifies the selected images.
- Action: Planned [#173](https://github.com/stanimirivanov/perfeng-deploy/issues/173)
- Expect: Required schema, permitted and denied operations, selected image digests and an accessible bucket.
- Stop/resume: Observe each original Job and independent effect. Never replay a completed Job.

For a newly reviewed release with password-file support, the schema and grant
Jobs project only migration-password from the existing Database Secret. Supply
one nonempty value without CR, LF or NUL. Keep the raw value out of manifests.
Each Job writes a mode 0600 login file as UID 999 on a memory volume and
removes it on exit. On refusal, check the selected key, Pod permissions and
trusted CA privately. Stop for owner review before any new attempt. Never
patch a retained Job or substitute a password environment variable.

The two role and Keycloak scripts and the migration binary still use their
reviewed password environments. This change grants no dispatch authority.

## policy — Publish the baseline

- Prerequisites: Approved policy bytes and scoped storage access.
- Authority: Storage approves the exact object.
- Action: Planned [#84](https://github.com/stanimirivanov/perfeng-deploy/issues/84)
- Expect: Independent read matches the selected bytes.
- Stop/resume: Recover an uncertain write by reading. Hold on a mismatch.

## access — Recheck scoped access after enrollment

- Prerequisites: Enrolled workload writer and approved receipt.
- Authority: Infrastructure approves scoped observation.
- Action: Supported workload-access
- Expect: Enrolled UID and expected authorization results.
- Stop/resume: Restore the exact binding and repeat the check.

After Infrastructure enrollment and before any approved workload sync,
Infrastructure supplies the UID-bound files under `enrollment/first-create/`,
the scoped stage observer registration at `workloads/registration.json`, and
the separately scoped `$WORKLOAD_WRITER` kubeconfig. Use the existing installed
session.

```sh
"$INSTALL_ENV/bin/perfeng-install" preflight "$CHECKOUT_SESSION" --live-writer "$WORKLOAD_WRITER"
```

Expect `"checked":"workload-access"` and the enrolled target UID. This command
needs the enrolled Kubernetes API. It checks the identities of the registered
stage observer and workload writer, then asks what each can do using
non-persisted SelfSubjectAccessReviews. It reads no Secret values and changes
no resources. A denial for an entire namespace can still hide a grant for one
name, so preflight checks both scopes in the same invocation.

For handoff Secrets and ConfigMaps, including controller readiness, the
observer must be able to get each input due through workloads. It must lack
get on later-only inputs, including the Run credential. The writer must
lack get on every input. Neither actor may patch, update, delete, list or
watch these inputs by name.

For Applications in `argocd`, the writer must have get and patch on each
selected workload. Both operations must be denied for the root, foundations
and other stages. The observer must lack patch on every Application in the
release. Neither actor may update, delete, list or watch these names.

For each of those resource kinds in its respective namespaces, both actors
must lack namespace-wide get, list, watch, create, patch, update, delete
and deletecollection. Secret checks always include `perf-platform` and
`perf-generators`.

On a missing grant, excess grant or inconclusive answer, stop before sync.
Keep the phase, owner, result and next action in the private record. Have
Infrastructure check the review service and effective bindings for the named
actor. Restore only the approved scope and repeat the same preflight from a
fresh process. Follow the named owner's instructions for identity or enrollment
failures.

A pass covers those operations at the time checked. Infrastructure still
reviews observer reads of individual Applications, unlisted names, other
namespaces, subresources and indirect access. Refresh stage evidence and
obtain separate approval before guarded sync. Disposable targets, checkout-13
and production remain gated.

## workloads — Sync and verify workloads

- Prerequisites: Fresh complete workload verdict and scoped writer.
- Authority: Operations approves sync. Identity approves the named login.
- Action: Planned [#175](https://github.com/stanimirivanov/perfeng-deploy/issues/175)
- Expect: Ready workloads, trusted laptop and Pod routes, named Console login and CI grant.
- Stop/resume: Inspect the original sync and refresh stale evidence before proceeding.

## run — Submit and verify one checkout Run

- Prerequisites: Named login, CI grant and verified baseline.
- Authority: Operations approves one submission. The named reader checks the result.
- Action: Planned [#174](https://github.com/stanimirivanov/perfeng-deploy/issues/174)
- Expect: One visible Run and its original report match registered size, digest and baseline.
- Stop/resume: Recover the existing Run ID before any new submission. Preserve timing, prompts, retries and help.

Submission is held for Deploy review of the Gateway and stage checks. Do not
start another attempt after a timeout. Preserve the private session, including
ci-run/intent.json and any accepted.json. Only the original principal, key
and request can recover it within the replay window. With missing state or
a closed window, ask Control Plane to reconcile before any further action.

## report — Check an already accepted Run and open its original

- Prerequisites: The same private session, signed release, enrollment and accepted Run receipt.
- Authority: The named reader has Run and evidence access. Control Plane supplies independent registration metadata.
- Action: Supported run-status verify-original
- Expect: The accepted Run ID, then verified with that ID, the registered byte count and SHA-256.
- Stop/resume: Keep the receipt. Resolve missing or conflicting evidence with Control Plane and repeat only the affected read.

Recover the accepted Run ID from the receipt in the same private session.

```sh
"$INSTALL_ENV/bin/perfeng-install" run-status "$CHECKOUT_SESSION"
```

Open https://console.checkout-439.test:18459 with the enrolled Gateway trust.
Sign in once as the named reader. In Find a Run, paste the returned ID into
Run ID and select Look up Run. Use Refresh Run detail until COMPLETED.
Stop on failure or a different ID. Under Artifact references find the single
normalized analysis-result/v1 entry and choose Download original report.
Save its unchanged bytes as ci-run/original.json inside the private session.
Have Control Plane save the authenticated GET /v1/runs/{runId}/artifacts
response for this ID separately as ci-run/artifacts.json. Never derive it
from the download or follow a storage URI. Stop until both independent
files are available for the same Run ID.

```sh
"$INSTALL_ENV/bin/perfeng-install" verify-original "$CHECKOUT_SESSION"
```

Verification compares the registration, original bytes, Run and candidate
IDs, test and policy ID, version and digest against the approved baseline.
The named reader must open that verified original and confirm it is readable.
Record elapsed time, retries and the result privately. Keep identity data,
report contents and credentials out of shared evidence. These reads grant
no submission authority. Checkout-13 and production remain gated.
