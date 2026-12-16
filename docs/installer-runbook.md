# Installer runbook

## Prepare the installer on Linux amd64

Start the #443 operator clock before laptop setup. Use the reviewed
`perfeng-handoff` 0.2.0 wheel, `installer-requirements.txt` and this book from
the same reviewed build. The build exports the hashed runtime requirements
from `uv.lock` alongside the wheel. Operations supplies those files in
`$INSTALLER_FILES`,
a private user-owned mode-0700 directory at `$CHECKOUT_SESSION`, and the selected
`$DESCRIPTOR_DIGEST` in `sha256:<hex>` form. Use a new `$INSTALL_ENV` path outside
the Deploy source tree and uv 0.13.7 with CPython 3.12.

```sh
uv venv --python 3.12 "$INSTALL_ENV"
uv pip install --python "$INSTALL_ENV/bin/python" --require-hashes -r "$INSTALLER_FILES/installer-requirements.txt"
uv pip install --python "$INSTALL_ENV/bin/python" --no-deps "$INSTALLER_FILES/perfeng_handoff-0.2.0-py3-none-any.whl"
```

Dependency installation needs access to the package index unless the reviewed
packages are already cached. If setup fails, restore access or obtain the matching
wheel and requirements from Operations, then resume at the failed command.

## Acquire and check before reservation

Operations places `enrollment.json`, the current signed `policy.dsse.json`, the
approval Git object store `approvals/`, the trusted root `trusted-root.json`
and pinned executable `cosign-linux-amd64` in `$CHECKOUT_SESSION/enrollment`.
The session starts without an acquisition receipt. Acquisition reads the
reviewed public registry by digest, verifies the signed policy and approval,
and checks the retained OCI closure and provenance with the enrolled verifier.
It needs public registry access and Git installed at `/usr/bin/git`. It uses
no private image reader credential. A verified result commits the layout, receipt and proof together
under `$CHECKOUT_SESSION/anonymous`.

```sh
"$INSTALL_ENV/bin/perfeng-install" acquire-approved "$CHECKOUT_SESSION" "$DESCRIPTOR_DIGEST" --anonymous
```

Before Infrastructure reserves anything, have it supply the private,
nonempty, user-owned mode-0600 `enrollment/control-plane-image-reader` file
in the session, the shared private `KIND_REGISTRATIONS` directory, and the
`$CHECKOUT_TARGET` key of the form `perfeng/<name>-disposable`.
Set `KIND_REGISTRATIONS` to the Infrastructure-provided absolute directory.
Use the pinned Linux amd64 kubectl v1.35.0 on PATH alongside Docker,
OpenTofu 1.13.10, Git, jq, flock and Bash.

```sh
"$INSTALL_ENV/bin/perfeng-install" preflight "$CHECKOUT_SESSION" --fresh-target "$CHECKOUT_TARGET"
```

Expect JSON with the verified descriptor, target and `"checked":"vacancy"`.
This check reruns offline receipt, approval, layout and proof verification.
It checks local tooling, registration vacancy, local Docker API access,
kind node absence, Docker port mappings and availability of loopback port 18459.
It checks the presence and file permissions of the private reader enrollment
without reading its contents. Remote private digest access and a cold-worker
pull require separate evidence under #167. Infrastructure rechecks vacancy
under the provider lock before any separately authorized reservation.

If acquisition refuses, Operations restores current signed inputs, the pinned
verifier or public connectivity. Repeat acquisition with the same digest in a
fresh process. An existing valid result is reverified locally and retained.
A damaged result requires Operations to preserve it and provide a fresh private
session. If preflight refuses, the named owner restores the local prerequisite
or confirms a different authorized disposable target. Repeat preflight.
Keep the JSON and timing record in the private session. Record measured elapsed
time per command and leave unmeasured operator time blank.

## Recheck scoped access after enrollment

After Infrastructure enrollment and before any approved workload sync,
Infrastructure supplies the UID-bound files under `enrollment/first-create/`,
the scoped stage observer registration at `workloads/registration.json`, and
the separately scoped `$WORKLOAD_WRITER` kubeconfig. Use the existing installed
session.

```sh
"$INSTALL_ENV/bin/perfeng-install" preflight "$CHECKOUT_SESSION" --live-writer "$WORKLOAD_WRITER"
```

Expect `"checked":"workload-access"` and the enrolled target UID. This command
needs network access to the enrolled Kubernetes API. It checks actor identity,
target UID and effective get and patch permission using authorization reviews.
On refusal, have the named owner restore enrollment or scoped access and repeat
from a fresh process. Keep the final stage verification and approval in the
guarded sync procedure. Checkout-13 and production remain gated.

## Read the release review before continuing

Use the Deployment mechanism classification job summary for the reviewed
revision. Expand the operator stages and match the action to its stable ID.
Scope and disposition alone do not prove an installed command is available.
An installed hold means the named effect is unavailable through the wheel.
For an applicable expired exception, stop and refer the ID to the listed owner.
Operations supplies the release-specific expiry check and independent evidence
under #73. A green PR check grants no deployment authority.

## PostgreSQL foundation inputs

Follow the [Database first-create and resume procedure](installer-procedure.md#deliver-the-two-postgresql-foundation-secrets).

## Storage credential delivery

Follow the [storage credential delivery section of the maintained installer
procedure](installer-procedure.md#storage-credential-delivery).

[The isolated comparison](decisions/0005-storage-credential-delivery.md#disposable-evidence)
recommends SOPS/age for #8 qualification. Hold SeaweedFS 4.45 pending Storage
assessment and qualified remediation or replacement. Do not provision from
the fixture. SeaweedFS first-create writer handover is held. See the
[disposable admission and withdrawal result](installer-procedure.md#seaweedfs-server-secret-qualification).
The [disposable writer-drain procedure](installer-procedure.md#verify-a-former-writer-has-drained-on-a-disposable-single-server-target) records how Operations counts and reconciles outstanding requests.

For the first SeaweedFS server input, follow the [disposable owner delivery and read-only recovery procedure](installer-procedure.md#deliver-and-recover-the-first-seaweedfs-server-secret-on-the-disposable-target). Keep checkout delivery held pending the per-effect decision.

## Combined foundation checkpoint

Follow the [single-target foundation check](installer-procedure.md#verify-all-foundation-inputs-together). An eligible result is the input to a separate foundation-sync decision.

For each separately enrolled disposable checkout follow the [disposable workload sync procedure](installer-procedure.md#disposable-checkout-workload-sync) after workload owner verification.

For a later approved Console graph, [run the maintained Console upgrade](installer-procedure.md#upgrade-console-on-the-enrolled-disposable-checkout).

The checkout-only CI proposal requires Gateway enrollment and fresh Run-stage evidence. Use `--start` once and `--resume` for recovery. Keep installed dispatch held. See [Submit or resume the disposable CI checkout Run](installer-procedure.md#submit-or-resume-the-disposable-ci-checkout-run).
