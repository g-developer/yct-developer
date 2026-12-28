# Review Checklist

Use this checklist for review and CR tasks after routing has identified the
active language and framework assets. Each item is a concrete question the
reviewer must answer from the diff, tests, or linked evidence. If the answer is
not visible, mark it as a gap instead of assuming compliance.

## severity

Give every finding one level. Use the same scale in every review so that two
reviewers grade the same defect the same way.

- `blocker`: must be fixed before merge. The defect lets an attacker in, leaks a
  credential or personal data, loses or corrupts data, or makes a failure look
  like success to the caller. Examples: SQL built from request input, a token
  written to a log, a swallowed error that returns a default value, a
  check-then-update race on stock or balance.
- `major`: fix in this change unless the author gives a reason. The defect
  breaks an active rule and will cause a bug or an outage under load or on a
  failure path, but needs no attacker and corrupts no data today. Examples: an
  unowned goroutine or thread, database access from a controller, a missing
  timeout.
- `minor`: does not block. Readability, naming, or structure that an active rule
  covers. Do not raise a `minor` finding that no active rule supports.
- `gap`: the evidence is missing, not the code wrong. Examples: no test for a
  changed branch, a contract that may already be published.

## style

- Does the change follow the active language formatter, naming rules, module
  boundaries, and framework idioms already used in the surrounding code?
- Are new abstractions smaller and clearer than the code they replace, with no
  clever control flow, hidden global state, or broad helper names such as
  generic `utils` additions?
- Does the diff avoid unrelated formatting churn, generated-file noise, and
  mechanical rewrites that make behavioral review harder?

## testing

- Are new or changed behaviors covered by deterministic tests for the normal
  path, boundary inputs, failure paths, and data-shape errors relevant to the
  change?
- When the diff changes integration boundaries, does it add or update tests at
  the same boundary instead of only testing private helpers?
- Does the CR show test coverage increment evidence: new test names, updated
  fixtures, removed obsolete assertions, or a clear reason why no new test is
  needed?

## error_handling

- Are expected failures represented by explicit error types, status mappings, or
  return values that preserve enough context for callers to react correctly?
- Does the change avoid swallowing exceptions, converting all failures into one
  generic message, or logging and continuing when the caller must know about the
  failure?
- Are resource cleanup, retry, timeout, and cancellation paths still exercised
  after the change?

## logging

- Do new logs help diagnose state transitions, external calls, or rejected
  inputs without exposing secrets, personal data, tokens, or raw payloads?
- Are log levels appropriate: debug for diagnostic detail, info for meaningful
  lifecycle events, warning for recoverable anomalies, and error for failed
  operations requiring attention?
- Does logging preserve correlation context such as request id, job id, dataset,
  user-safe identifier, or dependency name when such context exists upstream?

## comments

- Do comments and docstrings explain public contracts, non-obvious invariants,
  data assumptions, or migration constraints rather than repeating each line of
  code?
- When behavior changes, are nearby comments, README snippets, examples, and
  generated documentation updated or removed so they cannot mislead a later
  maintainer?
- Are TODOs tied to a concrete issue, owner, or follow-up plan, and are stale
  comments removed from the touched area?

## security_basics

- Does the diff keep validation, authorization, authentication, and output
  encoding at the boundary where untrusted data enters or leaves the system?
- Are secrets, credentials, internal URLs, customer data, and security-sensitive
  stack traces excluded from source files, tests, snapshots, logs, and errors?
- If the change touches dependencies or parsing, is there evidence that package
  trust, version pinning, injection resistance, and denial-of-service behavior
  were considered?

## Required domain design checks

Use these questions in `--stage pre` and in code review when the design touches
that behavior. Require concrete steps or examples. A pattern name alone is not
proof. Mark missing evidence as a gap, not as a confirmed defect.

### Aggregate writes

- Which aggregate root owns each write? Verify that callers invoke its behavior
  instead of mutating child state or writing through a child repository.
- Where does the root check its invariants? For a change spanning roots, identify
  each write boundary and explain how the workflow preserves consistency across
  those boundaries.

### Aggregate optimistic locking

- For concurrent writes to an existing aggregate, where does the store compare
  the expected version and write atomically? A separate read and equality check
  does not protect the write.
- What happens on a version conflict? Require a visible conflict branch, such
  as a zero-row update or a failed compare-and-set. Any retry must re-read state
  and recheck the invariant. Document exceptions to optimistic locking and the
  protection they provide.

### Saga compensation idempotency

- What stable Saga and step key identifies a compensation? Verify that duplicate
  delivery cannot undo the same effect twice, including after a crash between
  the effect and the acknowledgement.

### Saga empty rollback

- What durable evidence proves the forward step succeeded before compensation
  reverses it? If compensation arrives first, record that outcome without
  performing the reverse action.

### Saga hanging

- Can a delayed forward step still run after an empty rollback? Verify that it
  checks the same durable state or fence before producing an effect. Otherwise,
  the Saga can leave an effect that will never be compensated.

### Domain primitives

- Use a money value, decimal, or integer minor units with explicit currency and
  rounding. Is any domain amount modeled or calculated with `float64`?
- Do a named type, enum, or equivalent and explicit transitions constrain domain
  state? Allow strings at a transport or persistence boundary only if the
  boundary validates and maps them before they reach domain logic.

## CR-specific compatibility checks

- API compatibility: identify public functions, routes, CLI flags, config keys,
  schema fields, events, and exported types touched by the diff; verify that
  signatures, defaults, serialization, and error contracts remain compatible or
  that the PR explicitly documents the breaking change.
- Behavior change recognition: compare old and new behavior for user-visible
  flows, persistence, concurrency, caching, retries, and observability; flag any
  silent behavior change even when the implementation looks locally cleaner.
- Test coverage increment: map each intended behavior change to a new or updated
  test, fixture, golden file, or manual QA note; if no new test exists, require a
  written rationale tied to low risk, unreachable code, or existing coverage.
