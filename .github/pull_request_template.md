## Summary

## Operator evidence

Use the [installer intent](https://github.com/stanimirivanov/perfeng-deploy/blob/main/tasks/plan.md#installer-intent).
<!-- Replace the questions with answers. Label planned checks and unknowns.
For unrelated changes, explain why the installer is unaffected. -->

- What could the operator do before and after? Identify an advance, safety fix or maintenance.
- Which installed command produced what result, and which step consumed it?
- Which fault exposed the problem? Compare requests and effects with the valid control.
- How far did one session get? Identify simulations, isolated checks, interventions and the first gap.
- What is safe next? If blocked, name the missing evidence, owner, alternatives and condition for resuming.

## Deployment mechanism classification

<!-- List affected inventory IDs separated by commas. For a change with no mechanism impact, enter “none — ” followed by a specific reason. -->
Mechanisms:

<!-- Before delivery, validate this body with:
uv run --locked --extra publisher python -m qualification.review --base <target-ref> --pr-body <body-file>
Start with the suggested IDs and review source matches for missing mechanisms.
The job summary shows pending decisions and dated exceptions.
Qualification assertions belong in the exercised substrate's conformance evidence.
Native configuration profiles cite the actual API and selected values; stronger
settings than an upstream baseline do not alone make a custom substrate.
Resolve a failing preflight before delivering implementation as complete.
Custom operational authorization/recovery rules still need their own classification.
See docs/decisions/0004-standard-substrates.md. -->

## Verification
