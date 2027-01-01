# Verify a distribution offline

[Issue #315](https://github.com/stanimirivanov/perfeng-deploy/issues/315) is
an offline Go candidate. The existing #325 decisions cover retained preflight
on the previous executable only. Keep the approved distribution in service.
The candidate needs a separate executable decision and Operations assessment.
No installation, target access, signing, publication or registry access follows.

## Inputs and custody

For qualification use Linux amd64, a private executable /tmp with enough
per-user quota, and an isolated user-owned mode-0700 session. Use private
directories and mode-0600 data. Deploy authenticates the installer and the
exact operator book against an independent approved inventory **before**
launch. Rehashing an executable from inside the process cannot provide that
initial guarantee. Preserve the existing Operations enrollment unchanged.

| Session path | Supplier and meaning |
| --- | --- |
| `selection.json` | Deploy supplies a separate authenticated local selection. Never accept this file from the distribution. |
| `enrollment/` | Operations supplies enrollment, current signed policy, trusted root and pinned offline Cosign. Qualification uses synthetic authority only. |
| `distribution/book.md` | Exact operator book bytes. |
| `distribution/approval.dsse.json` and `distribution/approval-membership.json` | Signed approval and original Git membership evidence verified against the policy-selected commit. |
| `distribution/layout/` | One recorded OCI layout with descriptor copy, index, layout marker and blobs including the detached proof. No fallback or network lookup. |

The selection is a strict JSON object. Its ten required fields are
`platform` (linux/amd64), `source` (distribution), `descriptor` and `bundle`
(full approved package references with SHA-256 digests), `builder` (the
selected signer), `revision` (Deploy Git commit), `installer` and `book`
(SHA-256 digests with algorithm prefix), and `installerBytes` and `bookBytes`
(integer lengths). Keep this file independent of the supplied content.
This proposed Deploy file does not change the Operations record format.

## Run and recover

Use the [operator book](installer-runbook.md#offline-bootstrap-candidate-for-315).
The explicit digest must agree with the approval. New Argo manifests require
the top-level type for the empty config. Retained preflight continues to
recognize its historical graph. Production material identities in provenance
remain separate from the tools used to qualify the reader.

The installer locks the session directory and writes `.acquiring/`. It verifies
the staged graph, selected materials, proof and preparation Job templates,
checks current authority again, then renames without replacement and syncs
the parent. The committed `anonymous/` contains the layout, exact approval,
membership, v1 receipt and a separate copy of the selection. Require a complete
successful JSON result and then run preflight in a fresh process. Stop before
vacancy. A failure after rename can leave a complete acquisition.

* With a sole committed result, retain the authority, approval evidence, book
  and independent selection. Restore the output channel and explicitly repeat
  acquisition to reverify the committed layout and sync the parent. The
  original distribution blobs are unnecessary for this check.
* With staging, conflicting content or both directories, stop. Deploy should
  preserve the original session, establish exclusive custody, compare the
  selected records and determine whether commitment occurred. Only after
  proving no prior commitment may the owner quarantine the original staging
  intact outside the active path and retry from verified inputs.
* Operations owns expiry, withdrawal, denial and loss of trust. Suspend use
  and require renewed authority. Never reinstate withdrawn policy. Independent
  offline copies can miss subsequent denials.

## Acceptance boundaries

Use the paired installed bootstrap and retained controls in the retained
preflight workflow. The bootstrap test replays isolated synthetic approvals,
checks exact output and records attempted effects. The recorded HTTPS test
uses an in-memory transport. The installed source is a local layout.
The selected members are already rendered JSON. These checks do not qualify
general YAML conversion, arbitrary schemas, multi-platform indexes, live
acquisition, publication or machine-crash durability. Keep SDK issues 50–55
and 57–59 open where their broader contracts remain unproved.

The standalone preparation checker now builds from the root module and shares
the restricted v1.35 evaluator with the installer. Preserve the review of
the expanded build inputs before any separate release decision. A rollback
must restore reviewed source, module files, executable and matching inputs
together, preserving the output-failure correction and current authority.
