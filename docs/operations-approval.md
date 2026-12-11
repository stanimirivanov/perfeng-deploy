# Resolve an Operations approval offline

The laptop starts with a trusted enrollment directory and one SHA-256 descriptor digest. The directory is provisioned independently of the publisher and the acquired release. Install the locked publisher extra for Ed25519 verification. Operations retains its signing key in its own custody.

| Local input | Contents and owner |
| --- | --- |
| `enrollment.json` | Operations enrolls `project`, `package` (the fully qualified GHCR releases repository), `operationsKey` (base64 of the raw 32-byte Ed25519 public key) and `minimumVersion` (a positive integer). Operations maintains this trusted anti-rollback floor independently of cached release evidence. |
| `policy.dsse.json` | The current Operations-signed DSSE envelope. Operations distributes policy every 12 hours and on revocation. Envelope type is `application/vnd.perfeng.policy.v1+json`. |
| `approvals/` | The enrolled private approval repository, already synchronized and integrity-checked on the laptop, including the selected commit and its trees and blobs. The resolver uses local Git plumbing and never fetches missing objects. |
| `offline-verifier-image` | For approval preparation, Operations enrolls a single reviewed `repository@sha256:<digest>` reference to a Linux amd64 image with no declared volumes. Stage the reviewed image in the laptop's local Docker engine before starting. |

The policy payload binds the enrolled `project`, numeric `version`, `issuedAt`, `expiresAt`, full 40-hex `approvalCommit`, exact permitted build certificate `issuer` and `signer`, `trustedRootDigest`, and the arrays `deniedReleases` (SHA-256 digests) and `deniedSigners` (identities). UTC timestamps use whole seconds and a trailing Z. Trusted time must be on or after issuance, before expiry and strictly less than 24 hours after issuance. Resuming acquisition requires the current policy and enrolled version floor again. Copying an old file does not refresh its signed issuance time.

For `sha256:<hex>`, Git reads `projects/<project>/approvals/sha256/<hex>.dsse.json` at the selected commit. The envelope type is `application/vnd.perfeng.approval.v1+json`. The signed payload contains exactly `project`, `descriptor`, `bundle` and `approvedAt`. Both references use the enrolled releases package with a SHA-256 digest. The descriptor must match the requested digest. Approval must precede or coincide with issuance of the selecting policy. This timestamp starts the 180-day retention floor.

Both envelope types carry base64 `payload` plus one entry in `signatures` with a base64 `sig`. The enrolled key verifies the DSSE pre-authentication encoding of the exact payload type and payload bytes. Each approval lookup returns the two approved references, policy restrictions and exact signed evidence for independent verification. Acquisition and offline provenance verification still have to check the descriptor, bundle, release and signer against these results before installation.

## Protected candidate publication

Infrastructure first qualifies the two installed private package names and the server-side retention controls under [#226](https://github.com/stanimirivanov/k8s-infrastructure/issues/226). Before enabling publication, require evidence that the publisher may create a missing retention tag but cannot overwrite or delete an existing one, including during concurrent writes. A client-side existence check cannot establish this property. Configure a protected main branch and a restricted GitHub environment named `release-publisher`. Operations sets the environment variable `PERFENG_GHCR_PUBLICATION_QUALIFIED` to `true` only after accepting the provider evidence.

From protected main, an authorized publisher runs **Publish release candidate**. The workflow renders the selected commit, verifies the OCI layout, and copies workload, enrollment and installer manifests by digest in order. The protected runner selects a checksum-pinned CPython 3.12.14 distribution containing the tar writer and built-in zlib 1.3.2 compressor. Pinned ORAS 1.3.0 reads each manifest and its children back. Retention tags use `sha256-<full D hex>-workload`, `-enrollment`, `-installer` and `-provenance` in their respective packages. A rerun verifies matching state, resumes from missing tags on an authoritative successful listing, and stops on a conflicting digest or uncertain registry response. An existing provenance tag must recover a valid signature over the exact expected statement from the protected workflow identity.

Cosign 3.0.2 uses GitHub OIDC to sign the SLSA v1 in-toto statement for D after the three manifests have been verified. The OCI 1.1 proof manifest binds D as its subject and retains the Sigstore bundle. Before reporting a candidate, the publisher reads D and the retained proof by digest through the installer’s acquisition reader. This checks the referrer’s subject, config and layer descriptors, including exact sizes, on both first publication and resume. Operations receives both fully qualified digest references from the successful workflow summary and verifies the candidate and independent recovery copy before recording approval. Only Operations can start the retention clock by approving the release. Hold current, rollback and shared content through its final dependent approval and at least 180 days from each approval. Provider cleanup and restore evidence for both real releases is required for M1 acceptance.

## Verify both copies before signing

Run approval preparation as the enrolled, unprivileged Linux amd64 laptop
user. Infrastructure provides access to the approved local Docker engine at
`/var/run/docker.sock`. Use a private local `TMPDIR` with room for Cosign and
the retained archive. Operations supplies the private, operator-owned age
identity for local decryption, the pinned Cosign 3.0.2 executable and the
trusted root whose digest matches the current signed policy.
[Enrollment inputs](encrypted-acquisition.md)

Operations retrieves the primary ciphertext and restores a second one from the independent recovery source qualified under Infrastructure #226. Confirm the restore used that source and retain its recovery evidence. Two local files can verify the bytes but cannot establish independent storage or custody. Refresh the complete checkout from the canonical protected Operations branch before preparing an approval. Operations controls a single serialized writer, forbids force pushes and changes to existing approval paths, and checks that its branch tip remains current before pushing. The signed policy commit must be an ancestor of the local authoring tip. A local ancestry check alone cannot establish that the remote tip is current. Use this checkout and the package references from the successful protected publisher.

Before an approval exists, Operations obtains the two fully qualified refs from the protected publisher's successful run and dispatches the protected read-only acquisition workflow on the reviewed main commit. Use the resulting run's successful attempt and retrieve its single `handoff.age` artifact as the primary copy. This administrative read can retrieve a proposed candidate; it grants no installer authority. The ordinary laptop installer resolves only signed, policy-selected approvals. Do not select one input from two downloads of the same Actions artifact as the recovery copy.

```sh
gh workflow run acquire.yml --repo stanimirivanov/perfeng-deploy --ref main \
  -f descriptor_ref="$DESCRIPTOR_REF" -f bundle_ref="$BUNDLE_REF"
```

For the independent input, restore the same D, provenance manifest and all referenced blobs from the Infrastructure-qualified backup. Operations must supply an age-encrypted, digest-addressed handoff produced from those restored bytes and retain its restore receipt. A source location with independent custody and a qualified restore/acquisition path is still required under #226. An unavailable recovery source withholds approval.

```sh
python -m handoff prepare-approval "$ENROLLMENT" "$DESCRIPTOR_REF" "$BUNDLE_REF" \
  --primary "$PRIMARY_CIPHERTEXT" --recovery "$RESTORED_CIPHERTEXT" \
  --identity "$AGE_IDENTITY" --approval-checkout "$OPERATIONS_CHECKOUT"
```

This Operations-only command validates both encrypted closures independently against the enrolled signing policy, exact subjects, provenance, indexed manifests, handoff and SBOM. It runs the checksum-pinned Cosign offline inside the enrolled, locally present image for both copies. Docker disables networking and pulls, uses the operator's nonzero UID and GID, drops all capabilities, disables health checks and uses a read-only root filesystem. The four explicit mounts are the verified Cosign executable, policy-bound trust root, attestation and descriptor. They are read-only. The age identity, approval checkout, Docker socket and Kubernetes configuration stay outside the container. [Docker run options](https://docs.docker.com/reference/cli/docker/container/run/) · [Docker none network](https://docs.docker.com/engine/network/drivers/none/)

A missing, truncated, substituted or unverified copy withholds the signing payload. A shared file or hard link cannot satisfy the two-copy check. Follow the refusal before signing, committing approval or using the target.

| Refused operation | Next safe action |
| --- | --- |
| Load enrolled policy or read its trust root | Ask Operations for the current signed policy and matching trusted root. Check the trusted clock and enrolled policy floor. |
| Read the age identity with private permissions | Restore the correct operator-owned readable identity with Operations. The ordinary verifier never asks for an approval-signing key. |
| Access local Docker or select its image | Ask Infrastructure to restore the approved engine access or Operations to stage the exact enrolled digest. Run the same command under the enrolled user once restored. |
| Run isolated Cosign verification | Keep the approval on hold. Ask Operations to verify the retained evidence and trust, or Infrastructure to diagnose the isolated runtime. |

After restoring a prerequisite, repeat the same command from a fresh shell with the same enrolled directory. The command rechecks policy after both copies pass. A matching existing signed decision returns its original approval time. Preserve that envelope and commit. A conflicting or locally altered committed record requires owner resolution. For a new decision, Operations signs the resulting payload using its own DSSE signer, records the envelope at the digest path, and commits it before issuing policy that selects that commit. The preparation command and the publisher and acquisition workflows have no approval-signing role.

Calculate the 180-day hold from that preserved approval timestamp in UTC. Before Operations can authorize retirement, reconcile a complete authoritative roster of enrolled targets, current and rollback digests, and open installation, qualification and recovery holds. Missing records keep the hold. Remove shared content only after its last dependency is released. The current Deploy repository has no authoritative target roster or open-work register; it cannot authorize retention-tag deletion. Actual provider cleanup and independent restore of both releases (with an unprotected collection control) remain #226/M1 acceptance evidence.
