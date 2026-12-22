# Synthetic installer evidence

The subject is the descriptor built from `installation_release()` with the
shipped checkout package names, both foundation Applications and the
retained roles, Keycloak and migration Jobs. Like the operations-provenance fixture,
it uses a local test CA, synthetic transparency logs and an invalid-domain
builder. Only public evidence is retained. The test keys were ephemeral.
The pinned Cosign verifies the bundle offline. This grants no release or
target authority. Keep the older signed graph as the missing-member control.

For #280 the synthetic descriptor is
`sha256:901f2c7f4c1eca83bd581ef236b39700bfde5ed1debc90fa1f8b1c95419e6e9a`.
The archived public bundle and root cover the corrected Database and
Infrastructure and Operations roles under the checkout package names in
`packages.json`. The harness enrolls stage owners from `release/delivery.json`
independently of the synthetic graph. Infrastructure retains a separate
worker key. The selected image now has a synthetic linux/amd64 config
and an uncompressed tar layer. The recorded worker retrieves both by digest
using the delivered pull Secret. Its test assertion has no live authority.
