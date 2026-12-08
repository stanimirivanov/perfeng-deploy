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

For the synthetic #226 rehearsal on protected main, select `qualify_access` while the production gate is closed. Use the reviewed retained descriptor and provenance references. The acquisition job logs the token exchange and manifest request outcomes for the two fixed tenant B digests, then attempts to tag a disposable tenant A candidate manifest with a unique run/attempt tag. An HTTP 403 at token exchange records a scope denial before a manifest request was possible. For a masked B read (404), pair the observation with a tenant B authorized read and hash of the same digest at rehearsal time. An absent fixture cannot qualify isolation.

The job checks the original tag and digest against the expected manifest bytes before and after the write attempt. A separate read-only job repeats both checks and verifies the attempted tag is absent, including after a failed probe. Record both job results, the B controls, and the sole encrypted artifact ID in #226. An unexpected successful write fails qualification and leaves the unique tag available for Operations inspection.
