# Installer release procedure

For a published OCI release, select one descriptor digest and use the Operations enrollment on the installer laptop. The acquisition procedure dispatches the approved references, retains the encrypted result and independently verifies its release content, provenance and approval. Repeat offline verification for each current or rollback release before using its members. Private hosted qualification is tracked in Infrastructure #226. [Acquire one approved release](encrypted-acquisition.md)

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
   On confirmed root absence, obtain Operations approval to **create the root**
   through the protected route and create it once. Observe the stored root and
   verify its approved identity, ownership and state. Reuse an exact authorized
   root, including after interrupted creation, once these checks pass.
2. Obtain separate Operations approval to **sync the root**. Keep child
   Applications on manual hold. Immediately before sync, the protected route
   repeats the root and existing graph checks above and revalidates the target,
   release, verification policy and every due [#20](https://github.com/stanimirivanov/perfeng-deploy/issues/20)
   row against the current target, evidence and stage. Sync only the approved
   root. After interruption, establish which resources reconciled and verify
   their ownership and expected state before resuming under applicable approval.
3. Observe the target after reconciliation. Match each expected namespace,
   workload AppProject and child Application to the verified graph, checking
   ownership, child sources and destinations. If anything is missing, foreign
   or ambiguous, hold foundation sync for resolution.
4. Before foundation sync, check every handoff row due at this stage against
   the target, including evidence for required external objects and keys.
   Obtain foundation sync approval. Immediately before each sync, the protected
   route revalidates every due #20 row against the current target, evidence and
   stage. Hold on any failed or uncertain check. Sync only the selected
   foundation Applications and confirm their expected state before preparation.

The payload index records each member’s stage, effective namespace and owner.
At the separately approved native preparation stage, use the installer-owned
members in index order: the preparation ConfigMap, followed by bucket,
database roles, Keycloak database, migration, schema qualification, runtime
grants and execution registry. Supply private values through the approved
target route. Deploy tracks live submission and recovery of interrupted
preparation writes in [#21](https://github.com/stanimirivanov/perfeng-deploy/issues/21).

## Rehearse Operations promotion with the synthetic release

On protected Deploy main, select **Qualify private GHCR retention → bootstrap-argo** once if the candidate Argo package is absent. This publishes a disposable text marker. Confirm both candidate packages are private, Deploy has Write there, and Operations has Read. Confirm the two retained packages are private, Operations can write there, and Deploy can only read them. Keep `PERFENG_GHCR_PUBLICATION_QUALIFIED` closed.

Run **Stage synthetic promotion candidate** on protected main with no inputs. The workflow packs a ConfigMap-only graph, stages the workload and enrollment in the candidate Argo package, and stages the installer and its signed provenance in the candidate release package. To reproduce D offline, run the locked publisher Python with `qualification/candidate.py "$NEW_LAYOUT"` in the reviewed checkout. The builder checks the SHA-256 of `qualification/input.json` before using its contents. Compare D with the reviewed Operations enrollment. Record both immutable digest references and the successful run. Operations promotes those exact four manifests and their blobs using the enrolled retained destinations. The references inside the release already name the retained destinations, allowing the installer to reproduce D after copying.

After Operations readback, dispatch **Acquire encrypted release handoff** with the retained descriptor and provenance references to exercise the read-only encrypted transport. An encrypted artifact proves acquisition. Installation additionally requires the current Operations-signed approval, independent recovery evidence and successful laptop verification described above. Keep synthetic evidence under Infrastructure #226.

For the first promoted synthetic release, dispatch **Qualify private GHCR retention → retained-probe** on protected Deploy main. The job uses the disposable bootstrap versions from Operations run 48032306409 for mutation attempts in each retained package. For a retained DELETE, accept HTTP 403 or 404 only when the publisher first verifies the exact version ID, canonical URL, digest and sole disposable tag, and the independent package reader subsequently resolves the original tag and hashes the fetched manifest bytes to that digest. A missing precheck or readback leaves the denial unverified. Review all six results and the independent readback of the four promoted manifests before recording a pass in Infrastructure #226. An allowed or inconclusive operation requires Operations review before retry.

For the matched DELETE control under Infrastructure #226, dispatch **Ordinary publisher matched DELETE control** on protected Deploy main after Operations grants temporary package Read on the private disposable control. Record the publisher GET/DELETE/GET request IDs and give the successful run ID to Operations for the Admin leg on the same version.

### Request a signature for the reviewed checkout

Operations reviews the source, full package, descriptor and unsigned statement in
[the disclosure decision](https://github.com/stanimirivanov/perfeng-deploy/issues/68#issuecomment-7555904690).
The protected reproduction was run 48324069776. Signing has its own workflow
commit, run and time. The installer descriptor binds both Argo graphs through
its config. The ordinary publication flag stays closed.

Before dispatch, configure the separate `checkout-signing` GitHub Environment
for protected branches, with the single Operations account `stanimirivanov`
(user ID 9111727) as required reviewer. Disable administrator bypass and allow
the sole operator to review their own dispatch. The workflow checks these
settings before scheduling the job and reads back the approval on that run.
Qualify the actual pause and release controls before relying on them.

On protected main select **Publish release candidate**, enable **sign_only**
alone, and inspect the prepare-signing summary before approving the pending
deployment. Match the signing-workflow merge SHA to the reviewed PR, the
source SHA and both hashes to the disclosure decision, and the service and
trust pins to [the reviewed files](../qualification/checkout-signing/pins.sha256).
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

### Qualify admission before root activation

Infrastructure enrolls the root-only AppProject on the dedicated checkout target.
Operations supplies its observed UID to the existing approved `preview-root`
command using `--hold-project-uid UID` and `--checkout-enrollment`. Check the
reported registration UID, approval, project and graph before using the
`admission` List. The CLI only renders the list. Infrastructure installs both
policies and bindings first, verifies their observed generations and CEL type
checks, then applies `qualification/checkout-hold/access.yaml`. Merge the two
adjacent JSON patches into the existing argocd-cm and argocd-rbac-cm ConfigMaps
in argocd. Preserve all unrelated accounts and policy entries.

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
