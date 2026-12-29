# Synthetic installer evidence

The subject is the descriptor built from `preparation.release.selection()` with the
shipped checkout package names, both foundation Applications and the
roles, Keycloak, migration, bucket, runtime-grants and schema-qualification
consumers. The last three omit internally produced script mounts and serve
only for input discovery. Like the operations-provenance fixture,
it uses a local test CA, synthetic transparency logs and an invalid-domain
builder. Only public evidence is retained. The test keys were ephemeral.
The pinned Cosign verifies the bundle offline. This grants no release or
target authority. Keep the older signed graph as the missing-member control.

For #298 the synthetic descriptor is
`sha256:8ff58be08a8630b4b597cda91ff03727f0817ad143f1204d7681a9c632cad46c`.
The archived public bundle and root cover the Storage and Operations bootstrap
input as well as the Database and registry inputs under the checkout package names in
`packages.json`. The harness enrolls stage owners from `release/delivery.json`
independently of the synthetic graph. Infrastructure retains a separate
worker key. The selected image now has a synthetic linux/amd64 config
and an uncompressed tar layer. The recorded worker retrieves both by digest
using the delivered pull Secret. Its test assertion has no live authority.

The wheel harness compares each installed worklist with an independently
rendered and verified unsigned release from HEAD. It checks all inputs and
consumer bindings due through that stage, including the whole PostgreSQL
password Secret and its versioned key contract. Later workload consumers
are outside this comparison. For comparison only, the harness omits delivery
prose and maps maintained component revisions to the fixture's single
revision of forty lowercase a characters. It leaves the signed descriptor,
requirement digests, consumer identities and owner assertions untouched.

The layout directory retains the exact synthetic subject above for the Go
reader. It was reconstructed offline from the same test selection using Go,
USTAR and native gzip compression. Its descriptor digest matches the subject
in provenance.json. TestInstalled creates a temporary test enrollment and
detached proof manifest and uses the pinned offline verifier. Neither the
enrollment nor any test signing key is part of the installed command.
