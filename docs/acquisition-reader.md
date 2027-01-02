# Perfeng acquisition readers

## Administrative read before approval

Deploy maintains `perfeng-read-retained` for the administrator checking the
[Operations recovery result](https://github.com/stanimirivanov/registry-operations/tree/6e8b4c1be59307d8d9b5bd505ac6f1d28ae97e63/internal/promotion).
The installer requires an approved descriptor and cannot perform this earlier
check. Keep candidate inspection in the publication procedure. Neither a
candidate digest nor the output of this check selects an installation.

On Linux amd64, use the independently built Go command and a private, unchanged
0700 directory containing the five original regular files from the recorded
store, mode 0600. Use a clean absolute path without dot or parent
components. Run outside the checkout with no credential or network access.

```sh
perfeng-read-retained "$SESSION"
```

Require exit zero and one complete JSON line with `checked` equal to
`offline-pre-approval`, the recovered request ID below and `roles` equal to 4.
The reader compares the exact completion before opening retained responses.
It checks each recorded package address, original manifest, config and layer,
P's subject D, D's workload W and enrollment E, and the ordered inventory
against the readback. It never follows a source reference. On any refusal
or partial output preserve the disputed copy. Ask Operations to restore the
same complete recording in a fresh directory and repeat. Never retry by
tag, substitute a candidate or rerun promotion.

### Effective access and reader restrictions

The [agreed grants](https://github.com/stanimirivanov/registry-operations/blob/31ac40bbd52d35bd8d615217fddfb74730c31234/projects/perfeng/README.md)
are expectations for qualification. Infrastructure #226 must verify actual
access. Write includes read. Deploy jobs share repository grants but the
acquisition job restricts its token to reads. The offline command uses none.

| Principal | A candidate Argo and releases | A retained Argo | A retained releases | Both B packages |
| --- | --- | --- | --- | --- |
| Deploy publisher | Write | Read | Read | Deny |
| Operations promotion | Read | Write | Write | Deny |
| Deploy acquisition job | Read, prohibited for retained selection | Read W and E | Read D and P | Deny |
| Argo repo-server | Deny | Read | Deny | Deny |
| Infrastructure B publisher | Deny | Deny | Deny | Write |
| Anonymous | Deny | Deny | Deny | Deny |

Under `ghcr.io/stanimirivanov/`, select only
`registry-qualification-a-retained/releases` and
`registry-qualification-a-retained/argo`. The two packages under
`registry-qualification-a/` are candidate sources even for identical bytes.

### Recording and limits

The [five files](../cmd/perfeng-read-retained/testdata) are the unmodified
synthetic store from Operations 6e8b4c1, using the Go test session in
`internal/promotion/resume_test.go`. After the first offline completion,
reopening with empty Completion recovered the same mappings without replay.
The installed reader accepts only this snapshot. Its independent trust
anchor is the SHA-256 of the entire recovered completion, including the
signature. The public test seed cannot establish independent custody.

- Request ID `sha256:557e28af276cdf7e6e7ad90d8563b393ff37b4c265438d3f9d81e7c960c93181`
- Completion SHA-256 `a75a555c7154cfdc42b41a0dfaa92c5ff736c7dc06cc20f0891228bb29b2634f`
- Readback 71/1, original attempt unknown, inventory `sha256:4d10143be755792c1b0f9df8f9ec536f73451be8e5fb48a6e6911f2be3e1cb7d`

To reproduce the Operations test store, set `TZ=Europe/Sofia` (+02:00 for
the recorded times). Its sample serializes local time in the policy hash.
Reconstructing that policy under UTC produces a different hash. Reading
the original snapshot works in either timezone. The synthetic recording
substitutes the producer signature verifier.
It tests private package routing and OCI bindings only. It cannot verify
the actual private D 0e12d017, hosted proof, live grants, custody, recovery
copy or release authority. Operations #13 owns independent approval.
Both promotion routes remain frozen. No installation or registry write
follows. Keep the approved installer's single descriptor interface unchanged.

## Separate approved acquisition procedure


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
