# Acquire an approved release

For the supported installer invocation, enrollment, retry and offline verification, follow the [encrypted acquisition procedure](encrypted-acquisition.md).

The protected acquisition job calls `python -I -B -m handoff acquire-stream --workflow-status --descriptor REF --bundle REF` with the two tenant A release references from the laptop-verified approval. It supplies the Actions actor and job token through the process environment. The command writes an uncompressed digest-addressed tar to a pipe. Consume it through the success-gated encryption step described in [issue #12](https://github.com/stanimirivanov/perfeng-deploy/issues/12). The consumer must discard the entire stream on failure, including when a digest mismatch is discovered after bytes have entered the pipe.

Qualification uses the two private packages under `ghcr.io/stanimirivanov/registry-qualification-a-retained/`. The reader uses a package-scoped pull token in memory. Only the pinned GHCR token endpoint receives the job credential. A blob may follow one HTTPS 307 to the approved delivery host with fresh request headers. Private GHCR qualification and production package selection require separate review.

## Private workflow failures

The workflow reads both pipeline statuses. It discards both stderr streams,
including any value that looks like a valid code. The optional
`--workflow-status` mode returns a number for typed reader refusals and
suppresses debug detail. Ordinary CLI diagnostics are unchanged. Only a
successful reader and encryptor can promote the partial ciphertext to the
single upload path. If both fail, inspect the encryptor first.

| Exit from reader | Workflow code | Safe next action |
| --- | --- | --- |
| 20 | `registry-refused` | Check the approved references, retained objects and package pull grant. |
| 21 | `deadline-exceeded` | Check registry connectivity and downstream encryption. |
| 22 | `bundle-integrity` | Restore the complete approved bundle and verify its digest. |
| 23 or invalid reference | `invalid-input` | Resolve both digest references again from the same approval. |
| 24 or staging failure | `input-output` | Check private runner storage and transport availability. |
| Other failure | `reader-failed` | Hold the attempt and ask Deploy to reproduce with synthetic data. |
| Recipient mismatch | `recipient-refused` | Have Operations check the enrolled recipient fingerprint. |
| Encryption failure | `encryption-failed` | Check the verified age tool and recipient before retrying. |

Keep tokens, response bodies, local paths and partial bytes private. Reconcile
the existing dispatch receipt before retrying. Only a successful recorded
attempt can be resumed.

## Qualification wire format

The V2 descriptor is an OCI image manifest. Its config media type is `application/vnd.perfeng.release.config.v2+json`. Its config object contains exactly `format` (`perfeng.release.v2`), `targetCapabilities` (an array of capability names), and `workload` and `enrollment` (fully qualified Argo package references at SHA-256 digests). The offline publisher, acquisition reader and independent verifier share this V2 config. The installer layer and each Argo manifest’s single layer use `application/vnd.oci.image.layer.v1.tar+gzip`. Argo uses an OCI empty config. The provenance manifest follows the [Cosign v0.3 bundle layout](https://github.com/sigstore/cosign/blob/v3.0.2/specs/BUNDLE_SPEC.md), with D as its OCI subject. Cosign 3.0.2 also writes the Sigstore bundle media type in the empty config descriptor’s optional `artifactType` field. The reader accepts that value on the provenance config and checks the subject, digests and sizes. The laptop validates the signed statement and approval independently. [Cosign 3.0.2 referrer writer](https://github.com/sigstore/cosign/blob/v3.0.2/pkg/oci/remote/write.go#L283-L300).

Each unique digest becomes a regular tar member at `blobs/sha256/<hex>`. The qualification ceilings are 4 MiB per metadata object, 128 MiB per layer, 128 unique members, 512 MiB each for received object bytes and the tar stream, and five minutes overall. Review these ceilings against actual current and rollback releases before activation. Retry a failed acquisition from its approved references. For a retained current-format rollback candidate, use Deploy's verifier with its own approved descriptor digest. For a superseded bundle, use the original historical verifier in Perfeng Environment. See the [installer release procedure](installer-procedure.md).

The CLI requires stdout to be a pipe. Its only registry credential inputs are `GITHUB_ACTOR` and `GH_TOKEN`. Use a protected job, disable Python bytecode writes and core dumps, and encrypt the stream before retaining any result. The workflow requires a protected main revision and Operations enrollment. Use hosted acquisition only under the approved private qualification or release procedure.

## HTTPS transport qualification

The reader uses Python’s standard-library HTTPS transport. The HTTPX candidate merged duplicate Content-Length headers and left a peer connection open after a TLS handshake timeout. The loopback comparison did not measure stalled DNS resolution or TCP connection establishment. [Original transport comparison](https://github.com/stanimirivanov/perfeng-deploy/blob/55e6c55b9beb7e7c32d24c7aa60f89a71ecea737/docs/acquisition-reader.md#https-transport-qualification)

Run `uv run --locked pytest -q tests/test_acquisition_cli.py` for the shipped reader’s loopback checks. They exercise ambiguous response framing, credential stripping on redirects, deadline cleanup, blocked output and the Cosign 3.0.2 fixture. The reader loads OpenSSL’s default trust paths, which can honor `SSL_CERT_FILE` and `SSL_CERT_DIR`. Live GHCR qualification is tracked in [issue #12](https://github.com/stanimirivanov/perfeng-deploy/issues/12).

## OCI client comparison for #182

Keep the shipped reader. Use ORAS for publication and offline interoperability.
The [#73 audit](https://github.com/stanimirivanov/perfeng-deploy/issues/73)
can reuse the [fixture manifest evidence](encrypted-acquisition.md) and
the HTTPX result above. The comparison used the repository's [checksum-pinned
ORAS 1.3.0](../.github/actions/stage-oras/action.yml) on Linux amd64.
No live package, private credential or new dependency was needed.

### Reproduce the maintained checks

Stage the handoff CI tools including ORAS and Cosign. Run from the locked
checkout with PERFENG_TEST_COSIGN pointing to the pinned verifier.

```sh
uv run --locked --extra publisher pytest -q tests/test_acquisition.py tests/test_acquisition_cli.py tests/test_acquisition_isolation.py tests/test_public_installer.py tests/test_oras_publication.py tests/test_registry_contract.py tests/test_wire_contracts.py tests/test_oci_properties.py tests/test_delivery_actions.py
```

The two ORAS archive cases build an OCI layout **from the acquired tar
members**. They verify the exact unique member list, mode, time, size through
byte equality, digest and trailer before supplying the layout marker and
manifest index. ORAS reads every original manifest and blob by digest. The
tests independently check the proof subject against the selected descriptor.
This works for the synthetic private graph and the approved public fixture
with its historical package enrollment. The production package allowlist
is tested separately. The raw handoff tar contains only digest paths.
Direct ORAS layout reads fail because it has no `oci-layout` marker.

### Reproduce the client differences

The disposable comparison used `Graph.objects` from
[acquisition_graph.py](../tests/acquisition_graph.py) and the historical
`fixture_checkout(..., "real", ...)` objects from
[checkout_fixtures.py](../tests/checkout_fixtures.py). Serve each mapping
through the [loopback TLS replies](../tests/acquisition_wire.py). Use
127.0.0.1 and localhost on the same ephemeral port as registry and delivery
aliases with both SANs. Rewrite the challenge realm, service and redirect
authority to those endpoints. Retain the package paths, signed path and
query. Use anonymous token exchange for the public mapping. Send the OCI
manifest content type and requested digest header for successful reads.

For each endpoint use `oras manifest fetch` or `oras blob fetch` with
`--ca-file` for the fixture, `--registry-config` for an empty auth map,
`--output -` and the loopback package at the original digest. Pass only
a clean HOME and system PATH. For private fetches add `-u actor --password-stdin`
with synthetic input. Capture both streams privately and discard them on
failure. The trial adapter is intentionally excluded from the maintained suite.

| Control | ORAS 1.3.0 observation | Reader requirement |
| --- | --- | --- |
| Original signed delivery | Both modes normalized `/signed/../v2/` to `/v2/`. The fixture refused the request and stderr included the synthetic signed query. | Preserve the exact signed target and suppress private diagnostics. |
| Positive control | Changing only the prefix to `/signed/` returned the original bytes at all 10 private and 11 public endpoints. No cookie or authorization reached delivery. | Use one pull scope per package. Keep job credentials at the token endpoint. The clean environment is part of the trial. |
| Second 307 | Redirect the delivery response to `/second`. Both modes requested it and emitted five bytes before failing digest verification. | Stop before any second delivery request. |
| Wrong package or subject | Serve the descriptor from Argo, or increase the proof subject size by one and fetch the rehashed proof. Both fetches succeeded in both modes. | Reject misplaced roots before I/O and reject the unrelated proof even with a valid digest. |
| Reduced layer ceiling | A pipe reader obtained byte 4,097 of each largest blob. The fetch command had no graph budget. | Enforce the selected 4,096-byte test ceiling, total transfer, archive and member limits and one elapsed deadline. |
| Truncation or last-byte change | Drop the last byte or replace it with an exclamation mark. Both modes failed with bytes already on stdout (180,223 or 180,224 private and 5,333 or 5,334 public). | Treat all streamed bytes as tentative. The private pipeline discards failed output. Anonymous delivery exposes neither staging nor a receipt on failure. |

With the private fixture laid out locally, run `oras cp --from-oci-layout
--to-oci-layout` for the descriptor and then proof into one fresh destination
under distinct tags. The first copy brought 3 of 9 unique objects and both
together brought 6. The Argo references inside the release config require
explicit traversal. The existing typed-root round trip exercises those
separate copies. A generic copy alone cannot construct the approved closure.

### Maintenance decision

At Deploy base `35100f8`, the HTTPS adapter, registry transport and archive
writer have 146, 286 and 210 physical lines respectively. ORAS is already
staged for publication. Using it in the installer would add a separately
verified 11,489,428-byte executable on this platform. No complete module
could be removed by the tested substitution. It would still need package
and graph checks, redirect control before transmission, bounded process
and pipe handling, diagnostic isolation and exact archive assembly.
The 4 KiB probe measures output enforcement, not ORAS peak memory.
The shipped large-layer test separately limits reads to 64 KiB and checks
Python allocation. Reconsider only when a pinned client passes the same
cases and reduces maintained code. No change to release or target authority.
