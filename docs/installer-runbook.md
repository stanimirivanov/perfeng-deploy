# Installer runbook

Run the [independent checkout preflight](installer-procedure.md#independent-checkout-preflight) before reservation and repeat its live access check after enrollment, before workload changes.

## PostgreSQL foundation inputs

Follow the [Database first-create and resume procedure](installer-procedure.md#deliver-the-two-postgresql-foundation-secrets).

## Storage credential delivery

Follow the [storage credential delivery section of the maintained installer
procedure](installer-procedure.md#storage-credential-delivery).

SeaweedFS first-create writer handover is held. See the
[disposable admission and withdrawal result](installer-procedure.md#seaweedfs-server-secret-qualification).
The [disposable writer-drain procedure](installer-procedure.md#verify-a-former-writer-has-drained-on-a-disposable-single-server-target) records how Operations counts and reconciles outstanding requests.

For the first SeaweedFS server input, follow the [disposable owner delivery and read-only recovery procedure](installer-procedure.md#deliver-and-recover-the-first-seaweedfs-server-secret-on-the-disposable-target). Keep checkout delivery held pending the per-effect decision.

## Combined foundation checkpoint

Follow the [single-target foundation check](installer-procedure.md#verify-all-foundation-inputs-together). An eligible result is the input to a separate foundation-sync decision.

For each separately enrolled disposable checkout follow the [disposable workload sync procedure](installer-procedure.md#disposable-checkout-workload-sync) after workload owner verification.

For a later approved Console graph, [run the maintained Console upgrade](installer-procedure.md#upgrade-console-on-the-enrolled-disposable-checkout).

For CI submission and lost-reply recovery on a separately enrolled disposable checkout, use [Submit or resume the disposable CI checkout Run](installer-procedure.md#submit-or-resume-the-disposable-ci-checkout-run).
