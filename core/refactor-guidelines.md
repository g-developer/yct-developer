# Refactor Guidelines

Use these constraints for refactor tasks after the active language and framework
assets have been resolved. A refactor is acceptable only when the intended
behavior is preserved or when every intentional behavior change is explicitly
declared, reviewed, and tested. Treat each section as a checklist that can be
verified from the diff, public contracts, tests, and migration notes.

## project_layout

- Keep responsibilities at the same or clearer boundaries: modules, packages,
  layers, components, handlers, and services must not gain unrelated duties.
- Split large functions only when the extracted names reveal domain intent or
  remove duplicated behavior; do not create generic wrappers that hide simple
  code behind indirection.
- Preserve dependency direction between layers. Domain logic must not start
  importing infrastructure, transport, UI, or persistence code as a side effect
  of the refactor.

## api_design

- Do not change public API names, signatures, route paths, CLI flags, config
  keys, schema fields, exported types, or default values unless the PR explicitly
  declares a breaking change.
- When an internal interface changes, update all callers in the same change and
  verify that error contracts, return shapes, nullability, and serialization
  remain equivalent.
- New adapters or facades must have a narrow purpose and must not make the real
  behavior harder to observe in tests or reviews.

## dependency_management

- Do not add a runtime dependency for a refactor unless the diff explains why
  the standard library or existing project dependency cannot solve the problem.
- Keep dependency injection explicit. Replacing direct construction is valid
  only when it improves testability or boundary control without introducing
  hidden global state.
- Remove unused imports, packages, fixtures, and generated artifacts made stale
  by the refactor.

## error_handling

- Preserve every observable failure mode: exception type, status code, error
  message contract, retry decision, fallback behavior, and caller-visible return
  value.
- If error translation moves to another layer, prove that the new layer has the
  same context and can still log, wrap, or map the failure correctly.
- Resource cleanup, cancellation, timeout, and partial-write behavior must stay
  equivalent or be documented as an intentional behavior change.

## testing

- Keep all existing tests unless they assert behavior that the PR explicitly
  changes; update stale tests instead of deleting coverage to make the refactor
  pass.
- Add or adjust tests at the public boundary touched by the refactor, especially
  when extraction, dependency inversion, caching, concurrency, or serialization
  behavior changes.
- Run the project's normal test command and record any manual behavior evidence
  needed for paths that automated tests cannot cover.

## comments

- Update comments, docstrings, examples, README snippets, and generated docs so
  they describe the new structure and do not reference removed names or old data
  flow.
- Keep comments focused on invariants, compatibility constraints, migration
  decisions, and non-obvious tradeoffs; remove comments that merely restate the
  refactored code.
- If a TODO remains after the refactor, attach a concrete issue, owner, or
  follow-up trigger so the cleanup does not become permanent ambiguity.
