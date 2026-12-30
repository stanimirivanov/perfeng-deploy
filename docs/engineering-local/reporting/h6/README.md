# H7 · Retained installer evidence

This reporting branch tests the [reviewed Perfeng product](https://github.com/stanimirivanov/perfeng-deploy/commit/df8059ebe888384d59026ff1415999f9ed123269) using the [push-only workflow](../../../../.github/workflows/h7-reporting.yml). It adds no PR check, live operation or release authority. Keep [#321](https://github.com/stanimirivanov/perfeng-deploy/pull/321) and the [Operations decision](https://github.com/stanimirivanov/registry-operations/issues/13#issuecomment-8232066473) separate.

The [H6 record](record.json) and [summary](results.md) are historical expectations copied from the local engineering branch at `b820b1b`. The current run checks both the exact reporting checkout and the unchanged product tree. It requires an explicit pass from `TestRetainedMembership` before collecting either profile. It builds from a fresh archive of the product commit, collects two new isolated synthetic sessions and uses the existing governance tests to verify the book, inventory, restricted rebuild and session contents. It checks all required observations and messages.

| Control | Exit | Book | Installed evidence | Verdict |
|---|---|---|---|---|
| Complete | 0 | pass | pass | pass |
| Stale product revision | 1 | pass | fail | fail |
| Journey withheld | 0 | pass | skip | blocked |
| Original restored | 0 | pass | pass | pass |

## Repeat locally

Use a clean checkout of the exact reporting commit with its parent history. Stage the reviewed module cache, Go 1.27.3 linux/amd64, Cosign and kubectl as pinned in the workflow. Use private disk-backed temporary storage. Export the job and final step environment, including `H7_SHA` equal to the full reporting commit, `RUNNER_TEMP` pointing to fresh storage and `PERFENG_TEST_COSIGN` pointing to the verified binary. Put kubectl in `$RUNNER_TEMP/bin`. Run the final Bash step verbatim. Compare all H7 lines and input digests with the matching successful job. Preserve failed attempts.

Both the normal cgo build and a static control must independently reproduce all four outcomes. Report the two actual installer and paired evidence digests for each environment. The expected success diagnostic includes the locally rebuilt installer digest. Keep builder differences visible. Require exact static digests across hosts before claiming byte identity. The archive comparison does not establish a real approval, host vacancy, installation, full PR declaration, policy build or pilot result.
