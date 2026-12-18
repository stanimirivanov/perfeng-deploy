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
