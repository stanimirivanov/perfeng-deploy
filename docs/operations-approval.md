# Resolve an Operations approval offline

The laptop starts with a trusted enrollment directory and one SHA-256 descriptor digest. The directory is provisioned independently of the publisher and the acquired release. Install the locked publisher extra for Ed25519 verification. Operations retains its signing key in its own custody.

| Local input | Contents and owner |
| --- | --- |
| `enrollment.json` | Operations enrolls `project`, `package` (the fully qualified GHCR releases repository), `operationsKey` (base64 of the raw 32-byte Ed25519 public key) and `minimumVersion` (a positive integer). Operations maintains this trusted anti-rollback floor independently of cached release evidence. |
| `policy.dsse.json` | The current Operations-signed DSSE envelope. Operations distributes policy every 12 hours and on revocation. Envelope type is `application/vnd.perfeng.policy.v1+json`. |
| `approvals/` | The enrolled private approval repository, already synchronized and integrity-checked on the laptop, including the selected commit and its trees and blobs. The resolver uses local Git plumbing and never fetches missing objects. |

The policy payload binds the enrolled `project`, numeric `version`, `issuedAt`, `expiresAt`, full 40-hex `approvalCommit`, exact permitted build certificate `issuer` and `signer`, `trustedRootDigest`, and the arrays `deniedReleases` (SHA-256 digests) and `deniedSigners` (identities). UTC timestamps use whole seconds and a trailing Z. Trusted time must be on or after issuance, before expiry and strictly less than 24 hours after issuance. Resuming acquisition requires the current policy and enrolled version floor again. Copying an old file does not refresh its signed issuance time.

For `sha256:<hex>`, Git reads `projects/<project>/approvals/sha256/<hex>.dsse.json` at the selected commit. The envelope type is `application/vnd.perfeng.approval.v1+json`. The signed payload contains exactly `project`, `descriptor`, `bundle` and `approvedAt`. Both references use the enrolled releases package with a SHA-256 digest. The descriptor must match the requested digest. Approval must precede or coincide with issuance of the selecting policy. This timestamp starts the 180-day retention floor.

Both envelope types carry base64 `payload` plus one entry in `signatures` with a base64 `sig`. The enrolled key verifies the DSSE pre-authentication encoding of the exact payload type and payload bytes. Each approval lookup returns the two approved references, policy restrictions and exact signed evidence for independent verification. Acquisition and offline provenance verification still have to check the descriptor, bundle, release and signer against these results before installation.
