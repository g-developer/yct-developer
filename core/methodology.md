# Runtime Methodology

This file covers judgment that the executable protocol cannot decide by itself.
It is not a duplicate command sequence. Use it when the request is ambiguous,
when resolver output is incomplete, or when fallback standards must be recorded
without pretending that the gap disappeared.

## Fuzzy Task Recognition Decision Tree

Start from the user's requested outcome, not from the files that happen to be
present.

1. If the user asks to create behavior, add a feature, wire an integration, or
   produce a patch from requirements, classify the work as `implementation`.
2. If the user asks whether a diff, PR, CR, commit, or proposed patch is correct,
   classify it as `review` or `cr`; do not silently turn judgment into editing.
3. If the user asks to reorganize code while keeping behavior stable, classify
   it as `refactor`, even when the change also requires small tests or docs.
4. If the user provides an error, failing test, production symptom, regression,
   or reproduction step, classify it as `debug` until the failure mechanism is
   understood.
5. If two classifications remain valid, choose the stricter profile for the
   immediate action: `debug` before `implementation` when a failure exists,
   `review/cr` before editing when the user asked for judgment, and `refactor`
   before `implementation` when behavior preservation is the central constraint.

Language and framework recognition follows observable evidence. Prefer file
extensions, package manifests, imports, framework annotations, route declarations,
test harnesses, and build commands over repository names or user shorthand. If a
snippet is too small to identify safely, state the uncertainty and apply only the
language-neutral core checklist until more evidence appears.

## Resolver Tie-Break Boundaries

When the resolver cannot handle the input, manual selection is allowed only
inside these boundaries:

- Use an asset only when language, framework, task type, and topic can be tied
  to visible evidence in the request, diff, or local repository.
- Prefer framework overlays over language assets only for framework-owned
  behavior such as routing, lifecycle, dependency injection, middleware,
  rendering, or serialization. Do not use an overlay to override a language
  safety rule unless the catalog records an explicit conflict decision.
- Prefer the task profile that would catch the highest-risk mistake. For example,
  behavior-preserving extraction should use refactor constraints even if the diff
  is large, and a failure fix should keep debug constraints even if it ends with
  new implementation.
- Do not invent standards for unsupported languages, frameworks, or topics. If
  no active or fallback asset applies, mark the scope as uncovered and keep the
  advice limited to project-local evidence.
- If multiple files imply different frameworks, apply the overlay only to the
  files that actually use that framework and record the mixed-context decision.

Manual tie-breaks are temporary. They select the best available evidence for the
current task; they do not change catalog priority, asset lifecycle status, or
future resolver behavior.

## Fallback Gap Record

A fallback gap record must make the missing standard auditable. Record:

- the command or resolver step that failed, including exit status or incomplete
  output when available
- selected language, framework, task type, and the evidence used for that
  selection
- fallback files actually read, including exact relative paths
- missing topics, missing framework overlay, missing active asset, or any file
  that was skipped because it was a placeholder or below the content floor
- risk impact on the current decision, such as reduced API compatibility
  coverage, weaker framework review, or absent language-specific testing rules
- the compensating action taken, such as applying the core review checklist,
  using project-local tests, or limiting the conclusion's confidence

Write the record where the decision will be reviewed later. For ordinary runtime
assistance, put it in the final answer under skill usage evidence or open gaps.
When a code contract or verification report is generated, include the same gap
summary in that artifact's notes or behavior-evidence field. When maintaining
this skill repository itself, use the active audit item, PR description, or a
governance report under `catalog/comparison-reports/`; do not hide the gap in
scratch notes that will be lost after the session.
