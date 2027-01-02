Synthetic refusal control for #315. The first preparation Job in the
bootstrap fixture requests a writable root filesystem here. Its member
digest, payload, SBOM, handoff, descriptor and synthetic proof were rebuilt.
The separately pinned public root verifies this changed descriptor with
offline Cosign. Only public test material is present. The preparation
decision must prevent commitment after successful proof verification.
