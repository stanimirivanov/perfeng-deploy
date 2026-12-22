# Synthetic installer evidence

The subject is the descriptor built from `preparation.release.selection()` with the
shipped checkout package names, both foundation Applications and the
roles, Keycloak, migration and bucket consumers. The synthetic bucket Job
omits the release script mount and is used only for input discovery. Like the operations-provenance fixture,
it uses a local test CA, synthetic transparency logs and an invalid-domain
builder. Only public evidence is retained. The test keys were ephemeral.
The pinned Cosign verifies the bundle offline. This grants no release or
target authority. Keep the older signed graph as the missing-member control.

For #287 the synthetic descriptor is
`sha256:6f96da7372f6e995a3de6afd83a29e31e88cb2d61cd30d0b3d2cccdbb1a9dc9e`.
The archived public bundle and root cover the Storage and Operations bootstrap
input as well as the Database and registry inputs under the checkout package names in
`packages.json`. The harness enrolls stage owners from `release/delivery.json`
independently of the synthetic graph. Infrastructure retains a separate
worker key. The selected image now has a synthetic linux/amd64 config
and an uncompressed tar layer. The recorded worker retrieves both by digest
using the delivered pull Secret. Its test assertion has no live authority.
