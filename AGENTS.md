# Perfeng Deploy

Read the workspace Perfeng work-start guide when present. Use the owner's checkout,
preserve unrelated changes and verify the issue, existing PR and base before editing.
For installer corrections use #162 for pickup order and the child issue for scope.
Keep production and checkout-13 gated. A ticket does not authorize live actions.

When planning, implementing or reviewing installer work, read the
[installer intent](tasks/plan.md#installer-intent) and its stopping rule.
Identify the operator outcome and the behavior to preserve before editing.
Use the [PR template](.github/pull_request_template.md) to compare the installed
action and its consumer before and after the change. Include the injected fault,
last continuous success, evidence limits and next safe action. If progress
depends on missing evidence or authority, report the decision to its owner.

## Python changes

Before adding or moving a module, read the [module map](docs/handoff-architecture.md)
and [interface tests](tests/test_interfaces.py). Identify the caller, the single
decision owned by the module and the smallest public operation that caller needs.

- Extend the existing interface first. Keep implementation in private Python modules
  under src. Expose a documented, typed facade with an explicit __all__ of at most
  five names. This applies to standalone modules too. Do not export plumbing to
  satisfy a test or make a qualification helper importable. Check the architecture
  table, diagram, import contracts and manual mutation selection after moving code.
- Parse external records once into typed values. Keep argparse, process configuration,
  environment lookup and output in adapters. Pass typed requests and results across
  boundaries. Use named fields for connection data, never positions in command argv.
  Keep process environments explicit and minimal and subprocesses bounded.
- Use typed refusals with a stable code and recovery action. Never branch on English
  text or punctuation. Distinguish invalid inputs from programming errors. Exercise
  both the user-visible remedy and the absence of effects through the supported API.
- Keep qualification fixtures and fault injection outside the installed operator
  surface. A move out of an excluded package requires checking the actual wheel and
  preserving the [proposal boundaries](docs/decisions/0004-standard-substrates.md).

## Changing tests

- Put new test modules under a capability such as tests/runs/ or tests/governance/.
  Use pytest markers for execution modes. Create directories only when needed.
- Exercise public interfaces. Never import another test module. Keep builders,
  recorded transports and fakes close to consumers. Share support across domains
  only when reused. Use conftest.py for fixture registration and lifecycle.
  Derive expected results independently of the implementation.
- Keep maintained commands under src/ with the Python gates above. Test doubles,
  embedded synthetic programs and normal test runners belong with their tests.
- Before a move compare pytest collection and update selectors, inventory evidence,
  documentation and CI together. Explain each deletion in the PR with the retired
  behavior or replacement regression. Preserve unique fault and recovery cases.
- Prefer cohesive files under 250 lines. Review cohesion above 400 and consider
  decomposition above 600. Size alone never blocks merge or justifies deletion.

After committing, run `uv run --locked --extra publisher pytest -q tests/governance/test_architecture.py`
with origin/main fetched. For stacked work set TEST_ARCHITECTURE_BASE to the
fetched target. CI uses the PR base and head SHAs. The check compares committed
changes to their merge base, leaving untouched debt alone. Review dynamic imports,
command wiring and fixture behavior manually. Fix new coupling in the affected
area without reorganizing unrelated tests.

## Packaging and delivery

Use pyproject.toml and uv.lock as the dependency sources. Generate hashed installer
exports from the locked runtime set into the release output. Test the exact wheel,
book and dependency export together outside the source tree. Verify packaged policy
resources before substituting a fixture. No second checked-in dependency export.
Keep temporary private material in the approved session and test cleanup on failure.

Update `docs/installer-runbook.md` in the same PR as any change to installer
behavior, prerequisites, recovery or the legacy procedure. Keep each real stage
within three calls across all headings, counting required diagnostics. Do not
hide calls in links, aliases or wrappers. Register supported examples with the
installed parser and bind write recovery to passing clean-wheel cases. Keep
unavailable actions planned with their open owning issue. Reserve rehearsed
status for sanitized evidence matching the stage and descriptor. Run
`pytest -q tests/installer` offline and keep the release workflow's link check.
See [T2 transfer review](docs/storage-rehearsal.md) for owner decisions.

Check the PR template and mechanism declaration
early and again on the committed head. From the checkout root, run
`uv run --locked --extra publisher python -m qualification.review --base origin/main --pr-body <body-file>`
against the intended PR base and body. Keep contributor tooling outside the installer wheel.

Run the public interface tests first, then the applicable [release checks](.github/workflows/handoff.yml).
Report actual results and gaps. Mutation testing remains manual. Stop at draft PR review.
