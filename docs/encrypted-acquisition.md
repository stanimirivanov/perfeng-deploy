# Acquire one approved release

Use the approved descriptor digest D and your existing Operations enrollment. The Linux laptop needs the locked publisher extra, the Git mirror and trust configuration in the [approval procedure](operations-approval.md), the operator-installed `age` decryptor on PATH, and an operator GitHub CLI session with permission to dispatch and read the acquisition workflow. No GHCR credential is required on the laptop.

Operations provisions three additional public files in the enrolled directory. Store the exact reviewed main commit of the acquisition workflow in `acquisition-revision`, the policy-bound Sigstore trusted root in `trusted-root.json`, and the Linux amd64 executable from the Cosign 3.0.2 release in `cosign-linux-amd64`. Keep the age identity and its independent recovery copy in Operations custody. The verifier checks the trusted root against signed policy and the executable against SHA-256 `46dbdcb5467a3dfec2526923d0b3365e40c8d9dc00ec23d5aca3437449e8cbfd`. [Cosign release](https://github.com/sigstore/cosign/releases/tag/v3.0.2)

```sh
python -m handoff acquire-approved "$ENROLLMENT" "$D" "$OUTPUT" --identity "$AGE_IDENTITY"
```

The installer resolves D against current policy, dispatches the approved descriptor and provenance references to protected main, and captures the returned run ID. It checks the workflow path, revision, branch, successful attempt and the unique matching artifact. The read-only job streams original bytes directly to the enrolled public recipient. Its artifact contains only `handoff.age`. The laptop checks the ZIP size and digest and completes decryption in private staging before opening the tar. It reconstructs the exact OCI closure, independently reproduces the release handoff and SBOM, checks every signed predicate field and calls the pinned Cosign verifier offline with the exact certificate identity, issuer and trusted root. Known policy changes during acquisition stop completion.

A successful command retains the original ciphertext, signed policy and approval envelopes and the run/attempt/artifact receipt in a new private output directory. The output also includes the Git commit and intervening tree objects in `approval-membership.json`. The offline verifier checks their Git object IDs from the current signed policy commit down to the exact approved path and envelope bytes, without Git or a mirror. A policy selecting a different commit requires fresh membership evidence. Keep these records in the same private custody as the approval repository. Use the retained ciphertext for verification with Actions and GHCR unavailable. Supply the currently authorized enrollment and policy at each use.

```sh
python -m handoff verify-handoff "$ENROLLMENT" "$D" "$OUTPUT/handoff.age" --identity "$AGE_IDENTITY"
```

On an interrupted retrieval, the sibling `OUTPUT.pending.json` retains the selection and dispatch receipt. After inspecting the recorded run, select a successful attempt explicitly; this resumes the recorded run without another dispatch. A pending intent without a run ID requires operator reconciliation of the uncertain dispatch. Failed attempts never promote a verified output directory.

```sh
python -m handoff acquire-approved "$ENROLLMENT" "$D" "$OUTPUT" --identity "$AGE_IDENTITY" --resume-attempt "$ATTEMPT"
```

The hosted acceptance still requires actual private packages, the protected workflow, Operations' approved configuration and separate read-only inspection of the same artifact ID. Complete those checks with [Infrastructure #226](https://github.com/stanimirivanov/k8s-infrastructure/issues/226).

## Rehearse installer token isolation

Run the separately authorized synthetic rehearsal with `qualify_access` on protected `perfeng-deploy/main` while the production gate is closed. Use the reviewed retained descriptor and provenance references. The workflow supplies its own job-scoped `github.token` as `GH_TOKEN` with `packages: read`, plus `GITHUB_ACTOR` for the GHCR token exchange. The protected checkout is pinned to the run revision. The fixed enrollment in the script supplies every package, original tag and digest. [GitHub Actions job tokens](https://docs.github.com/en/actions/concepts/security/github_token) · [Protected workflow](../.github/workflows/acquire.yml)

The workflow invokes `python3 -I -B qualification/acquisition.py probe`. The probe verifies the original tenant A manifest by both tag and digest and checks that the disposable tag is absent. It attempts reads of the two enrolled tenant B digests. A 403 at token exchange or manifest GET is an explicit denial. A B manifest GET returning 404 may mask a denial. Pair each masked result with the fixture custodian's authorized GET and matching SHA-256 for that exact digest at rehearsal time. An absent fixture cannot qualify isolation. [Infrastructure #226 rehearsal evidence](https://github.com/stanimirivanov/k8s-infrastructure/issues/226#issuecomment-7525494476)

The rehearsal fixes the fixture references and derives `acquisition-probe-<run-id>-<probe-attempt>` from the Actions run identity. It makes at most one manifest PUT of the verified original bytes, against that tag alone. OCI Distribution supplies the manifest operations, and HTTP supplies the observed response status. Fixture selection, attempt tag naming and the conservative interpretation of response statuses are evidence rules for this rehearsal.

| Result | Evidence and action |
| --- | --- |
| `denied` | HTTP 403 at the A push-scope exchange or the manifest PUT, followed by verification of both original references and absence of the attempted tag. An unexpected B result leaves overall isolation inconclusive even when the probe establishes an A denial. |
| `unexpected-write` | A 2xx manifest PUT response fails qualification, including when a later check fails. Use the exact disposable tag in the diagnostic and retain it for Operations inspection. |
| `inconclusive` | A failed precheck reports the exact disposable tag, its refusal reason and that no manifest PUT was submitted. A lost acknowledgement, other status, or failed check after a 403 leaves the write qualification unresolved. Inspect the independent readback for the recorded attempt. An absent tag cannot establish a denial when the acknowledgement is unknown. |

The probe step records its attempt before starting the command. GitHub Actions delivers the producer's job output to the separate job, which runs `python3 -I -B qualification/acquisition.py readback` with its own packages-read token and without installing the project package. It uses the recorded probe attempt, even if the readback job runs on a later attempt. It reads the original tag and digest, then verifies absence of that exact disposable tag. The original verified bytes and any extra authenticated response data stay out of the diagnostics. [GitHub job reruns and retained outputs](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)

The command reports local qualification evidence. Registry scopes govern access, and the protected Actions workflow governs dispatch. Rehearsal acceptance in #226 requires both job results, the B controls with the custodian's authorized evidence for every masked digest, and the sole encrypted artifact ID. Operations retains authority over acceptance and the publication gate. [Infrastructure #226](https://github.com/stanimirivanov/k8s-infrastructure/issues/226)

The fixture profile is a single OCI image manifest with an empty config and one synthetic `text/plain` layer. ORAS 1.3.0 reproduced the enrolled manifests offline. Each is 557 bytes and matches its pinned digest. The 64 KiB cap leaves ample room for the enrolled shape and bounds unexpected responses before decoding. An OCI image index receives a distinct refusal. For an unsupported manifest, verify the enrolled reference and producing workflow with the fixture custodian. Reads retry at most twice on transient transport failures, including DNS `EAI_AGAIN`, or HTTP 408, 429, 500, 502, 503 or 504. Permanent DNS failures stop the read immediately. The probe submits at most one PUT and discards its response body. [OCI Distribution manifest operations](https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md#pulling-manifests) · [OCI image index](https://github.com/opencontainers/image-spec/blob/v1.1.1/image-index.md) · [Tenant A producer](../.github/workflows/qualify-retention.yml) · [Tenant B producer](https://github.com/stanimirivanov/k8s-infrastructure/blob/829348b3982894a476264b05131a36160c960b6d/.github/workflows/tenant-b-controls.yml)
