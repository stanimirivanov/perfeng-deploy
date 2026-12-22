# Synthetic installer evidence

The subject is the descriptor built from `installation_release()` with the
shipped checkout package names, both foundation Applications and the
retained roles, Keycloak and migration Jobs. Like the operations-provenance fixture,
it uses a local test CA, synthetic transparency logs and an invalid-domain
builder. Only public evidence is retained. The test keys were ephemeral.
The pinned Cosign verifies the bundle offline. This grants no release or
target authority. Keep the older signed graph as the missing-member control.

For #278 the synthetic descriptor is
`sha256:92c78fc4f17996481c20b5ed54ad0fba29cc6b8c40f7a53558b801f3149059e8`.
The archived public bundle and root cover the corrected Database and
Infrastructure and Operations roles under the checkout package names in
`packages.json`. The harness enrolls stage owners from `release/delivery.json`
independently of the synthetic graph. Infrastructure retains a separate
worker key. Preparation objects and the worker observation are still fixtures.
