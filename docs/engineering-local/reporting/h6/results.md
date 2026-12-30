# H6 · Retained installer evidence binding

stanimirivanov/perfeng-deploy · Perfeng installer owner · Development · offline reporting

Tested `6613000ef98e5a533bf6f33b9541823e462bc9ea` against [this inventory](record.json). [Replay and profile limits](README.md).

Bind two matching sessions to the exact installer, revision, runbook, holds and proposal-free rebuild. A stale revision must be refused.

| Scenario | Exit | package | TestCandidateBook | TestInstalledEvidence | Verdict |
|---|---|---|---|---|---|
| complete | 0 | pass | pass | pass | **pass** |
| fault | 1 | fail | pass | fail | **fail** |
| unavailable | 0 | pass | pass | skip | **blocked** |
| restored | 0 | pass | pass | pass | **pass** |

A zeroed revision in a copy of the paired report triggered the stale evidence refusal. Without the journey and PR event variables the book passed but TestInstalledEvidence skipped.

**Retry.** Rebuild from the recorded revision, collect a fresh matching pair and check it with the original revision and book.

**Still open.** First collection refused a positive host control. The unchanged retry passed. The separate policy graph is incomplete here and draft #321 still fails operations-freshness.
