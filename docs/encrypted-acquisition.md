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
