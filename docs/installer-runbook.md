# Perfeng installer runbook

**Draft for operator review.** All stages below are planned. T2 will rehearse the storage section on a qualified disposable target with synthetic credentials using the production procedure. Fresh installation through the first authenticated Run and original report requires a later end-to-end rehearsal.

## Start with the release and target

Obtain the approved descriptor digest independently of the retained bundle. Record the approved target, dedicated context and independently observed cluster identity with Operations. Keep owner approvals and private inputs in the authorized target handoff. Keep credential values out of the release, shell output and rehearsal evidence.

From the verifier checkout, set `BUNDLE_DIR` to the retained bundle directory and `DESCRIPTOR_DIGEST` to the approved digest. This check is offline.

```sh
python -m handoff verify "$BUNDLE_DIR" "$DESCRIPTOR_DIGEST"
```

On success, use the verified handoff for each consumer’s namespace, object, keys, delivery role and deadline. On failure, stop and resolve the bundle or digest with Deploy. The [release guide](../README.md#publish-and-verify-a-retained-candidate) describes candidate verification. Authenticated publication and qualified Argo consumption have separate milestones.

## Enroll the target — planned

Obtain the separate create and sync approvals from Operations. After approved enrollment, verify namespace identity and ownership. Pause before foundation sync for the server authorization input. Digest-pinned enrollment and its resume procedure await [M2 qualification](https://github.com/stanimirivanov/perfeng-deploy/issues/13).

## Prepare and verify storage — planned for T2

**Before the rehearsal.** Storage and Operations must supply the approved provisioning procedure for the four consumers, the private route to the target, scope of each identity, a supported cutover for the fixed-name immutable server Secret, and the maximum time from emergency revocation to rejection by the service. Record who may approve a restart. These choices and the exact provisioning commands are pending review in [T2](https://github.com/stanimirivanov/perfeng-deploy/issues/8). Pause here until the instructions for the chosen mechanism are available.

| Step | Installer action and expected result | If interrupted or the result differs |
| --- | --- | --- |
| 1. Deliver server authorization | After namespace enrollment, follow the approved private provisioning path. Validate required keys before submission and retain value-free confirmation bound to the target and object identity. Proceed to authorized foundation sync only after that confirmation. | After a lost acknowledgement, obtain evidence of the matching object and version. Stop for owner resolution on missing evidence, foreign ownership or ambiguous state. |
| 2. Prepare the bucket | Observe the intended SeaweedFS server Ready. Deliver the bootstrap Job credential by its handoff deadline. Run the retained bucket Job at the approved preparation step. Verify its identity, completion and access to the intended bucket. | If the Job or bucket outcome is uncertain, preserve the attempt. Have Storage inspect the existing Job and bucket before authorizing a retry. |
| 3. Publish the baseline | Verify the selected policy bytes against Packaging. Use the authorized writer to read the versioned object. Reuse an exact match. Only after confirmed absence and Storage approval, issue the create-only conditional write. | On timeout or precondition conflict, read back and compare the exact bytes before deciding whether another attempt is needed. Stop on mismatch or uncertain ownership. |
| 4. Prove restricted access | Use the restricted reader profile for a bounded read. Verify total size, digest and byte equality. Exercise the pinned reporting consumer’s policy read. With the restricted identity, try a policy write that would otherwise succeed. Require an authorization denial and independently re-read the unchanged original. | A duplicate conditional write can fail even for an authorized writer. If the denial is ambiguous or the Pod read fails, retain the evidence and stop. |

For the named candidate, the [bucket procedure](https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/gitops/release-workflows/scripts/bucket.sh) and [pinned policy read](https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/named-checkout-preview.md#L759-L793) show the expected operations. Use the package selected by the verified release.

### Storage lifecycle rehearsal — planned

On the disposable target, keep the descriptor digest fixed. Interrupt routine rotation after the server accepts the replacement and before all clients switch. Resume from value-free version evidence for each consumer. Confirm replacement writer and reader access, continued denial of a policy write by the reader, and service rejection of the retired credential.

Interrupt delivery and verify existing workloads follow expiry and revocation policy. Pause fresh activation or rotation if current authorization cannot be established. Measure emergency revocation at the service against the agreed deadline. Restore delivery and verify one operator can resume. Check that rollback preserves the authorized credential, an incompatible layout stops before mutation, and pruning preserves credentials still needed by running Jobs or supported releases.

Retain the release digest, target and consumer identities, approvals, observed results, recovery actions and interruption duration. Record where another instruction or person was needed. Correct and re-exercise those steps before linking sanitized evidence and marking them rehearsed.

## Continue to the demo — planned

After storage, complete the separately approved database and workload stages. Verify access from the installer laptop and from Pods, submit the Run as the authorized CI identity, then sign in as the named reader. Open the Run in Console, open its original report and verify its registered size and digest. Follow the [milestone plan](../tasks/plan.md) for the owners and outstanding qualification evidence.
