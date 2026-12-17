The public GitHub CLI fixtures `reusable-workflow-artifact` and
`reusable-workflow-attestation.sigstore.json` are copied byte for byte from
[cli/cli](https://github.com/cli/cli/tree/ba1007a6a81227d9f4b7980fa89f5978ee1e9414/pkg/cmd/attestation/test/data).
The artifact is opaque input to Cosign. The GitHub workflow SHA extension on
the leaf identifies the caller commit. The URI SAN identifies the reusable
signer. The Perfeng signing route runs its signing step in the top-level
workflow itself. This fixture exercises Cosign offline with different issuer,
SAN and SHA expectations without obtaining a new certificate.

The checkout-signing trust root is the public Sigstore TUF target with the
enrolled SHA-256. The signing configuration is upstream sigstore/root-signing
Git blob beaadec8d8e704f29aea5a63c885e57c67802906.
