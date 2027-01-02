# Go retained-release preflight candidate

[#312](https://github.com/stanimirivanov/perfeng-deploy/issues/312) qualifies
plain preflight on Linux amd64. [Offline bootstrap](go-bootstrap.md) adds
acquisition in a separate synthetic session. Other routes refuse dispatch.
The existing approved installer and all publication and promotion holds remain
in force.

The candidate opens an operator-owned 0700 session. It verifies the five
retained records under the independent Operations enrollment, current policy,
Git membership and exact approval. It checks all selected OCI bytes, reproduces
the enrolled Argo graph, indexed resources, delivery inventory and CycloneDX
SBOM, then compares the signed SLSA claims. The policy-bound trust root,
pinned Cosign 3.0.2, proof and descriptor are private snapshots. Cosign
checks the attestation and transparency inclusion offline. The installer then
rereads all five records, checks the policy at the new time and refuses any
change, even a valid replacement. Only then does the
command read the pinned kubectl v1.35.0 executable. It never runs kubectl.
Success identifies the selected descriptor and asks Infrastructure to check
vacancy. No target is selected or contacted.

## Required machine-readable results

Every Perfeng command that promises a machine-readable result must complete
the operation and write the entire required result before returning success.
Consumers must independently verify successful status and the complete
expected result before granting credit. Discard failed or partial captures.
If a command can mutate state, reconcile its actual effects against the
original attempt before considering a retry. Lost output cannot establish
that a write failed. See [preflight recovery](go-preflight-assurance.md#recovery)
and the [separate programme assessment](https://github.com/stanimirivanov/deployment-primitives/issues/80).

## Reproduce the offline check

Use Go 1.27.3 and stage the module cache with the checked-in hashes.
The preparation adapter and installer share the root module and policy
implementation. Signing remains separate. Stage kubectl on PATH and point PERFENG_TEST_COSIGN at the reviewed
native executable. Run from a clean Git archive with a private temporary
directory outside the source tree. Before archiving, export
`PERFENG_JOURNEY_REVISION="$(git rev-parse HEAD)"` and archive that exact commit.
Keep that value for both the recorder and the independent review.

```sh
export GOWORK=off GOTOOLCHAIN=local GOPROXY=off
export PERFENG_TEST_INSTALLER="$(mktemp -d)/perfeng-install"
go mod verify
go vet ./...
go build -trimpath -buildvcs=false -o "$PERFENG_TEST_INSTALLER" ./cmd/perfeng-install
go test -count=1 ./...
go test -race -count=1 ./...
```

TestInstalled runs two isolated sessions with the signed synthetic #298
subject, independent ephemeral enrollments and pinned native tools. Each
checks all five records, withholds and restores the receipt and signed approval separately,
then exercises tool absence, tampering and proof failures. During the verifier
read, a synthetic withdrawal and a separately signed version change must each
stop the command before any kubectl open. Separate controls test signer denial,
expiry and the 24-hour limit while expiry is still in the future. Restoration
uses synthetic data only. Without both
tool variables the installed test cannot qualify a build.

For the independent classification job, use a fresh report path outside the
checkout. The recorder refuses to overwrite an existing report.

```sh
export CGO_ENABLED=0
go build -trimpath -buildvcs=false -o "$PERFENG_TEST_INSTALLER" ./cmd/perfeng-install
export PERFENG_CHALLENGE="$(tr -d '-' < /proc/sys/kernel/random/uuid)"
report="$(mktemp -d)/paired.json"
export PERFENG_BOOTSTRAP_PAIR="$report-bootstrap-"
for slot in 1 2; do
  PERFENG_BOOTSTRAP_EVIDENCE="$PERFENG_BOOTSTRAP_PAIR$slot" \
    go test -count=1 -run '^TestInstalledBootstrap$' ./internal/approval || exit 1
done
PERFENG_JOURNEY="$report" go test -count=1 -run '^TestInstalled$' ./internal/approval
export PERFENG_SEAL="$(sha256sum "$report.runs" | cut -d' ' -f1)"
PERFENG_CHECK_JOURNEY="$report" go test -count=1 -v ./tests/governance/retained
```

Use Linux strace with syscall injection and descendant tracing enabled.
Keep the challenge and seal outside the evidence under review. Repeat
with CGO_ENABLED=1 and a fresh directory for compatibility. Only the
static build and its canonical report must match across builders.
See the [assurance and recovery map](go-preflight-assurance.md).

The second process compares the complete paired observations, binary, book
and inventory with the expected stop and recovery. Run this in the clean
archive so the workflow pin check sees exactly the committed workflows and
nested actions. It rebuilds from an
explicit Go source list without proposal files. Both sessions exercise all
seven proposal rows even when the inventory is unchanged. The Go holds occur
before dispatch, including migration and policy publication. They establish
no writer readiness, attempted transaction or downstream recovery. PR events
also require PERFENG_PR_EVENT pointing to the GitHub event for the committed
base, head and declaration.

## Evidence limits and recovery

The fixture enters at retained preflight. It proves neither acquisition nor a
live Operations decision. No subsequent stage consumes a Go result yet.
The Go verifier emits sanitized progress JSON and a summary in its test log.
Read `verified_by_session` and `first_missing` in slot order. An invalid
shared binding withholds both results. A broken individual observation
withholds that session. Restore the original approved inputs and repeat
the entire offline check. Never combine observations from different runs.

Run `go test -count=1 -v -run TestBrokenFoundations ./tests/governance/retained`
for the separate #311 regression. The Go fixture interleaves executions
with verified markers to test their order. Historical replay diagnostics
stop at foundations at most. They confer no installed credit. The wider
#302 journey remains separate.

For #314, run `go test -count=1 -run "Book|CompetingEvidence" ./tests/governance/retained`.
The audit generates the expected paragraph from the installed progress limits.
It checks every byte before and after that paragraph against reviewed SHA-256
digests. Review the full guidance diff for competing claims and recovery changes
before revising either digest. Restore the reviewed book on mismatch and
repeat both sessions. A matching book alone establishes no progress.

[Operations accepted signed policy v1 with conditions](https://github.com/stanimirivanov/registry-operations/issues/13#issuecomment-8289397531)
for the #325 Go offline preflight only. The changed executable needs fresh
Deploy and Operations decisions. Review by 2027-01-29 UTC. An isolated
copy can miss a recent denial. Stop if the decision lapses, conditions change
or trust is uncertain. The review date never extends signed validity or the
strict age limit of less than 24 hours.

Operational use still requires an independently enrolled, current retained
control from Operations. Before cutover verify custody on the original
layout. Group-writable files and directories, hard
links and symlinked inputs are refused. Do not rewrite an approved session to
make the test pass. Restore the original approved selection or obtain a new one
from Operations. Withdraw the candidate on mismatch and retain the prior
distribution.

## PR verification

The read-only retained workflow runs on open, edit, reopen, synchronization
and readiness for review. Deployment mechanism classification independently
builds the PR head, checks the archived evidence and reads the event body.
From the full checkout at that same revision, with the installer and revision
variables above, run the declaration check with the actual event file.
Use the repository name in GITHUB_REPOSITORY and the trusted event's action,
number and current main SHA in PERFENG_ACTION, PERFENG_NUMBER and PERFENG_BASE.

```sh
PERFENG_CHECK_JOURNEY="$report" PERFENG_PR_EVENT="$event" \
  go test -count=1 -run '^TestCommittedDeclaration$' ./tests/governance/retained
```

A pending custom disposition blocks merge even when offline checks pass.
The historical release handoff is manual only. Do not dispatch it for PR
verification. No release artifact or live qualification follows from PR CI.
