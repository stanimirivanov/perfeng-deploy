# Installer release procedure

Use the trusted Deploy descriptor digest supplied with the approved candidate.
Verify the retained publication before using its root or preparation members.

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

The following live sequence awaits fresh-target qualification under
[#13](https://github.com/stanimirivanov/perfeng-deploy/issues/13). Existing
installations stay with their approved writer through explicit cutover. At each
mutation approval, revalidate the release verification policy against trusted
UTC time and the target's minimum version. An expired or revoked policy puts
the operation on hold.

1. Confirm the verified release and registered target against the approval,
   including the API/context, CA, cluster UID and enrolled controlling AppProject.
   Check the root identity, source revision, destination and manual sync policy.
   Obtain Operations approval to **create the root** through the protected route.
   If a root already exists or a create was interrupted, confirm its ownership
   and exact approved state before continuing. Hold for owner review on a
   mismatch or uncertain effects.
2. Obtain separate Operations approval to **sync the root**. Revalidate the
   target, release, current verification policy and inputs due at this stage
   through the protected route. Sync only the approved root. Keep child
   Applications on manual hold. If sync was interrupted, establish which
   resources reconciled and confirm their ownership before resuming under the
   applicable approval. Refer uncertain effects to the owner.
3. Observe the target after reconciliation. Match each expected namespace,
   workload AppProject and child Application to the verified graph, checking
   ownership, child sources and destinations. If anything is missing, foreign
   or ambiguous, hold foundation sync for resolution.
4. Before foundation sync, check every handoff row due at this stage against
   the target, including evidence for required external objects and keys.
   Obtain foundation sync approval and sync only the selected foundation
   Applications through the protected route. Confirm their expected state
   before preparation.

The payload index records each member’s stage, effective namespace and owner.
At the separately approved native preparation stage, use the installer-owned
members in index order: the preparation ConfigMap, followed by bucket,
database roles, Keycloak database, migration, schema qualification, runtime
grants and execution registry. Supply private values through the approved
target route. Deploy tracks live submission and recovery of interrupted
preparation writes in [#21](https://github.com/stanimirivanov/perfeng-deploy/issues/21).
