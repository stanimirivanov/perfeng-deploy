# Perfeng Deploy

Read the workspace Perfeng work-start guide when present. Use the owner's checkout,
preserve unrelated changes and verify the issue, existing PR and base before editing.
For installer corrections use #162 for pickup order and the child issue for scope.
Keep production and checkout-13 gated. A ticket does not authorize live actions.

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

## Packaging and delivery

Use pyproject.toml and uv.lock as the dependency sources. Generate hashed installer
exports from the locked runtime set into the release output. Test the exact wheel,
book and dependency export together outside the source tree. Verify packaged policy
resources before substituting a fixture. No second checked-in dependency export.
Keep temporary private material in the approved session and test cleanup on failure.

Update operator steps in the same PR. Check the PR template and mechanism declaration
early. Run the public interface tests first, then the applicable [release checks](.github/workflows/handoff.yml).
Report actual results and gaps. Mutation testing remains manual. Stop at draft PR review.
