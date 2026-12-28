---
name: yct-developer
description: |
  Coding standards for Go, Java, TypeScript, and Python, delivered as citable rules, code examples, and cases.
  Use it when the user asks to write, change, fix, debug, refactor, or review code in these languages,
  for example: "写个接口", "帮我实现", "改一下这个函数", "修这个 bug", "重构", "看下这段代码", "review", "CR", "PR 评审",
  "符不符合规范". Also use it to import or govern standards documents (see GOVERNANCE.md).
---

# yct-developer

This skill gives the agent the team's coding rules as text it can cite. Use it
for Go, Java, TypeScript, and Python work. It adds standards; the repository's
own instructions, tests, and formatters still apply and come first on conflict.

Standards ingestion, PDF book extraction/concurrent review orchestration (`scripts/books/batch_pipeline.py`), and catalog governance live in `GOVERNANCE.md` and `scripts/books/README.md`. Skip those
files for coding work.

## Runtime Protocol (Native Go CLI First)

Use the native Go single-binary `yct-developer` CLI (`yct-developer` in `PATH` or `~/.local/bin/yct-developer`) as the **primary** engineering gate for coding, refactoring, debugging, and reviews. It enforces high-order architecture/design patterns, dependency inversion boundaries, lock-order graphs, cross-language obligations, Qdrant hybrid rule retrieval, and plan-vs-code drift checks.

0. **Readiness & Project Hooks (once per repo)**:
   Check local readiness and wire project-level host hooks when working in an active repository:

   ```bash
   yct-developer doctor --root <user-project-root> --json
   yct-developer install-hooks --root <user-project-root> --hosts auto --json
   ```

1. **Identify context**: Language, framework (if any), and task type:
   `implementation`, `review`, `cr`, `refactor`, or `debug`.

2. **Pre-Flight (`yct-developer pre`, Design / Architecture Doc & Flowchart Gate)**:
   Before editing implementation files on non-trivial changes, write a structured `PlanInput` YAML/JSON outside the repository (fields: `id`, `title`, `summary`, `keywords`, `target_files`, `target_symbols`, `reuse_symbols`, `design_pattern` naming the concrete dispatch/registry mechanism such as interface/map table/functional option/builder, `flow_outline`, `main_flowchart` Mermaid `flowchart`/`sequenceDiagram` subject diagram, `critical_flowcharts` for concurrency/state-machine/sequence/recovery paths, `design_docs` Markdown architecture docs, `concurrency_notes`, `error_contract`, `skip_prior_justification`, `lsp_interface_change`) and run:

   ```bash
   yct-developer pre --root <user-project-root> --plan <out-of-tree-plan.yaml> --review --session <session-id> --json
   ```

   Multi-file plans (`>=3` files) without `main_flowchart` or `design_docs` trigger `audit_required` (`block` in strict mode). Inspect `architecture_review`, `retrieval.rules`, `applicable_constraints`, `issues`, and `serena_directives`. Resolve any blocking flowchart flaws (I/O under held locks across nested `subgraph`/`sequenceDiagram` `critical` scopes, async callbacks/goroutines spawned inside held locks or missing idempotency, happy-path-only flows without error/timeout/rollback/`alt` branches, unreleased locks, state bypasses), `design_pattern_smell`, `pre_rule_resolution_missing`, or `pre_design_redteam_finding` before writing code.

3. **In-Flight (`hook` & `deep-audit`, Edit-Time & Cross-File Structural Checks)**:
   Installed `PostToolUse` hooks run `yct-developer event` automatically after edits; you can also invoke In-Flight checks explicitly (writing `--findings-out` and `--topology-out` outside the repository):

   ```bash
   yct-developer hook --mode post-tool-use --root <user-project-root> --file <changed-file> --session <session-id> --json
   yct-developer deep-audit --no-external --root <user-project-root> --json --findings-out <artifact-dir>/findings.json --topology-out <artifact-dir>/topo.json
   ```

   Fix high-order findings as they appear: cross-layer imports (`dependency_layer_violation` / `arch_cross_layer_coupling`), cross-function lock-order cycles (`conc_lock_order_inversion`), blocking I/O under locks (`conc_io_under_lock` / `io_inside_lock`), unbounded outbound deadlines (`net.outbound.deadline_unbounded`), and deep nesting/parameter bloat.

4. **Post-Flight (`yct-developer post`, Final Gate & Throttled Tests)**:
   Run throttled real behavioral tests alongside the Post-Flight audit gate before concluding:

   ```bash
   yct-developer post --root <user-project-root> --plan <plan-id-or-latest> --audit --session <session-id> --json
   ```

   On multi-core macOS hosts, keep Go/frontend test execution throttled (`env GOMAXPROCS=2 nice -n 15 go test -p 2 -cpu 2 ...`). Resolve all `block` and `audit_required` findings—including `design_pattern_smell` when code fails to realize the promised Strategy/Factory dispatch mechanism, connection pooling (`net_conn_pool_or_keepalive_missing`), `sync.Pool` lifecycle hygiene, retry backoff, and transaction boundaries—before claiming completion.

5. **Code Review / PR Review (`yct-developer review`, Diff-Scoped Review Gate)**:
   For `review` or `cr` tasks (reviewing uncommitted changes, a commit, or a PR diff against `--base origin/main` / `HEAD~1` without requiring a prior coding plan):

   ```bash
   yct-developer review --root <user-project-root> --base <base-ref> --query "<review focus>" --json
   ```

   Add `--exec` to also run throttled build/vet/tests, or `--audit` for full-repo review. Review findings combine diff-scoped Track A/B high-order checks (architecture, design patterns, locks, concurrency, pooling, pipelines, security) with Qdrant-retrieved rules for `--query`.

---

## Python Reference & Topic Lookup (Secondary / Fallback)

When you need topic-paginated book/guideline lookup (`--topic <topic>:N`), governance/catalog tooling, or a pure-Python fallback on hosts without the Go binary, run from this skill's root directory:

1. **Checklist & Context Inspection**:

   ```bash
   PYTHONDONTWRITEBYTECODE=1 uv run python scripts/runtime_task_checklist.py --language <language> --framework <framework> --task <task> --query "<actual review question>"
   ```

   For `review` and `cr`, use the current review question as `--query`, for
   example "请求取消后，数据库查询是否停止，连接是否释放？".

2. **Legacy Staged Python Contract (Fallback)**:

   - **Pre**:

   ```bash
   PYTHONDONTWRITEBYTECODE=1 uv run python scripts/plan_code_with_skill.py --root <user-project-root> --language <language> --framework <framework> --task <task> --stage pre --pseudocode "<design-or-pseudocode>" --requirement "<requirement>" --files <target-files> --fail-on-revise --output <pre-contract.json>
   ```

   - **In**:

   ```bash
   PYTHONDONTWRITEBYTECODE=1 uv run python scripts/plan_code_with_skill.py --root <user-project-root> --language <language> --framework <framework> --task <task> --stage in --requirement "<requirement>" --files <changed files> --output <contract.json>
   ```

3. Read these fields of the output before writing or judging code:
   - `pseudocode_review`: pre-stage architecture verdict (`PASS`/`REVISE`), blocking findings, and design recommendations (Factory / Strategy / Singleton / layering boundaries).
   - `top_k_focus_rules` and `component_pitfalls`: focused stage-capped rules (`pre=7, in=4, post=6`) plus high-severity pitfall cards automatically triggered by detected file imports and AST signals (`redis_cache`, `sql_tx`, `mutex_lock`, `design_singleton_once`, etc.).
   - `rules`: the rule text. Each entry has a citable `rule_id` such as
     `asset_go_error_handling#2`, the `text`, a `tier`, and in a contract
     `applies` (`working` or `support`). The order keeps framework priority and
     query relevance across both work sets. `tier=core` rules always
     load and carry `authority=hard_constraint`. Books carry
     `tier=reference` and `authority=book_reference`; they do not override hard
     constraints. A query automatically opens matching topics and takes a small
     preview (`reference_preview_size`, currently 3 per asset). Query words and
     Chinese/English phrases determine one comparable score across assets.
     The full candidate set is scored once for preview, display and pagination.
     Nested matches count only their longest phrase; independent clues add up.
     Phrase length has logarithmic weight. Matching whole technical words in a
     book title supplies one context hint, adding at most one body score and
     requiring a body match; repeated title matches add no further weight.
     The current language and query file suffixes do not score on their own.
     These lexical scores do not establish semantic relevance.
     Framework rules come first; relevance order survives selection and display.
     No query keeps source order and the focus topics' first full page.
     Explicit `--topic <topic>` loads a full page (`reference_page_size`,
     currently 30). No applicable book reference is a valid result. `--topic <topic>:N` loads the first N
     pages, `--topic <topic>:all` loads the whole topic, and `--topic all`
     loads every rule (for audits only).
   - `reference_index`: per asset/topic, the book rule count, actual displayed
     IDs/count and full pages loaded. A preview has zero full pages loaded.
     `load_with` opens the first full page after a preview, then adds pages
     cumulatively. Keep the same query when expanding; earlier selected rules
     remain included. `book_title`, `source_path`, `evidence_unit` and
     `original_location` trace a rule back to its source.
   - `conflicts`: unresolved or recorded conflicts from the resolver. Preserve
     them in the contract and explain relevant decisions.
     When the change touches a topic that is not loaded, or the loaded page
     does not cover the code, rerun the same command with the entry's
     `load_with` argument before writing or judging code. Cite only rule IDs
     that are in the output you use.
   - `reference_page_size`: the explicit full-page size, also in the contract.
   - `examples`: code examples from the standards sources, grouped by asset.
   - `relevant_cases`: matching cases. A `coding` case carries its `code` and
     `rationale` inline; a `governance` case is about this skill itself and can
     be ignored for user projects.
   - `core_reference_paths`: read every file listed, starting with
     `core/methodology.md`.
   - `forbidden_patterns` and `behavior_evidence_required` in a contract.

4. Write or review the code against those rules. Follow a matching example or
   case pattern when one exists. Framework rules apply before language rules.

5. **Post (Python Compliance Review Fallback)**: Verify and review compliance in `--strict` mode (blocks `citation_only`, missing behavior evidence, missing risk-domain rules, and fatal AST checks):

   ```bash
   PYTHONDONTWRITEBYTECODE=1 uv run python scripts/verify_code_against_skill.py --root <user-project-root> --contract <contract.json> --files <changed files> --applied-rules <rule_id ...> --rule-evidence <rule-evidence.json> --behavior-evidence "<manual/QA/external evidence summary>" --strict --output <verify-report.json>
   PYTHONDONTWRITEBYTECODE=1 uv run python scripts/contract_compliance_review.py --contract <contract.json> --verification-report <verify-report.json> --strict
   ```

   For legacy Python edit/commit hooks without the Go binary, `scripts/yct_hook.py` supports `--mode print-claude-hooks` and `--mode pre-commit`.

   Pass the rule_ids the change actually follows to `--applied-rules`. An empty
   list is reported as `applied_rules_missing`. An id that is not in the
   contract fails the check. Legal IDs only declare use. They do not establish
   application or semantic correctness.

   For reviewable application, supply `--rule-evidence` with a JSON object:

   ```json
   {"applications": [{"rule_id": "<ID from this contract>", "path": "src/service.py", "line": 12, "behavior": "Executed TC-001; actual result matched expected result", "case": "TC-001; exact command and result artifact", "review": "Reviewer checked this rule against this location and result"}]}
   ```

   Paths must be relative to the real project, stay inside it, and name checked
   files. Lines must locate non-empty text. The report distinguishes
   `citation_only`, `located`, and `behavior_reported`. The last state records
   submitted execution and review statements. Semantic verification remains
   `unverified`; a person must check the rule, location, case and review. The
   scripts do not execute or certify the claimed tests. See `USAGE.md` for a
   runnable example. `--applied-rules` remains supported without this file.

   Both reports include `summary.rule_usage_by_tier` for `core` and `reference`.
   Loaded counts use this contract's rules, not the whole catalog. Declared
   counts use distinct legal IDs. Each ID counts once at its highest recorded
   state: citation only, located, or behavior reported. Semantic unverified
   counts cover declared IDs across those states; they are not another state
   to add. Zero applicable book rules is valid.

   Write `--behavior-evidence` against the contract's
   `behavior_evidence_required`, one scenario at a time. When a scenario is
   missing, the `behavior_evidence_incomplete` warning names it, for example
   `超时(timeout)`. Add the verified result for that scenario, or state that it
   was not verified. Do not claim a scenario that was not run. Negated or
   future-tense clauses do not count. Rollback, index/pagination, connection
   release, rounding, timezone, backoff/retry and idempotency are separate
   obligations when present in the contract.

   When the default runtime or toolchain cannot run the tests, for example the
   default Node cannot execute `.ts` files, first look for one on this machine
   that can: another installed version, a version manager, a cached
   compiler, or a runtime bundled inside an IDE (for example the JDK under an
   IntelliJ or Android Studio install, when `java` on PATH is only a stub).
   Run the tests with it and name it in the evidence. Report "not
   verified" only after that search fails, and list what was tried.

6. Report as described in Output Requirements.

### Command notes

- **Staged Pre / In / Post Precision Workflow (Go & Qdrant Unified Store)**:
  - **Native Go CLI**: The independent module lives at `yct-developer/` (module `github.com/g-developer/yct-developer`, Go version in `yct-developer/go.mod`). Build from that directory with `go build -o /path/to/yct-developer ./cmd/yct-developer`, or install with `GOBIN="$HOME/.local/bin" go install ./cmd/yct-developer`. Run `yct-developer doctor --root <user-project-root> --json`; add `--check-qdrant-schema` when explicitly checking the configured Qdrant service. See `yct-developer/README.md` for native Pre / In / Post commands. The Python CLI commands below remain available, and their AST bridge remains the separate `scripts/go_ast/` module.
  - **Catalog and Qdrant publication**: `rebuild_catalog.py --apply` publishes catalog files only. Candidate construction and catalog publication do not update the Qdrant server. After catalog acceptance, publish Qdrant in a separate, explicit operations step from this skill root: `/path/to/venv/bin/python scripts/qdrant_store.py build --root <accepted-skill-root> --qdrant-url <target-url>`. Use an environment with `qdrant-client` and `fastembed` installed; the default project environment does not install these packages. The default build requires dense embeddings and fails before opening the Qdrant client if model loading or vector validation fails. Use `--no-dense` only for an explicitly sparse-only build. Local fixtures can use `--qdrant-path <temporary-directory>`.
  - **Pre (Design / Pseudocode Review)**: Pass `--stage pre --pseudocode <draft-or-file>` to `scripts/plan_code_with_skill.py` to pull Top 5-7 architectural, lock-granularity, transaction-boundary, and cross-language universal design patterns (Factory / Singleton / Strategy) before writing implementation code.
  - **In (Function-Level Coding & Review)**: Pass `--stage in --files <go-files>` (optionally `--qdrant-url` / `--qdrant-path` and `--llm-rerank` for listwise LLM Top 3-8 selection); for Go, `scripts/go_ast_inspect.py` surfaces AST signals and preflight findings (`ast_preflight_findings`) alongside multi-path Qdrant recall (`top_k_focus_rules`).
  - **Post (Strict Static / AST Verification Gate)**: Pass `--strict` to `verify_code_against_skill.py` and `contract_compliance_review.py` to hard-block `citation_only`, missing behavior evidence, missing risk-domain verified rules, and fatal Go AST checks (mutex holding blocking IO/KDF, ignored `_` errors, unclosed SQL/HTTP resources, unchecked `net.ParseIP`, SQL concat, permissive key file permissions, unbounded HTTP clients).
- `--root <user-project-root>` only resolves relative file paths. It never
  selects the standards catalog: assets, rules, examples, and cases always load
  from this skill directory, and the contract records it as `skill_root`. Do not
  pass a user project as `--root` to `runtime_task_checklist.py` or
  `resolve_assets.py`.
- `--framework` may be omitted when no framework is present or known. For
  `plan_code_with_skill.py`, `--root` and `--output` may be omitted when not
  applicable; `--files` may be omitted only when no concrete file list exists
  yet.
- `verify_code_against_skill.py` requires `--files` because verification must
  know the reviewed files. `contract_compliance_review.py` requires both
  `--contract` and `--verification-report`.
- A contract kept only in the agent's reasoning does not count. Write it with
  `--output`; if it cannot be written, report that gap.
- Write the contract and the verification report to a temporary directory
  outside the user's project and outside this skill directory, for example
  `$(mktemp -d)`. Do not put them in the project tree or its parent, where they
  can end up in the user's commits. Name both paths in the final report.
- Contracts must be `status=ready` and structurally valid. Verification and
  compliance reject empty/failed contracts, malformed reports and identity
  mismatches. They retain global fatal issues and upstream failures. Zero checked
  files cannot produce positive evidence. A report is bound to the current
  language, framework, task, requirement, roots, scope and rule text when present.
- `rule_id` numbers can change after a catalog rebuild. Cite ids from the
  contract or checklist produced in the current task.
- All five supported task names are validated, including programmatic calls.
- `unknown_topics` lists `--topic` values that match no asset for this
  language. Fix the topic name; an unknown topic loads nothing.

### Diagnostic commands

Use these only to inspect routing or debug the catalog. They do not replace the
contract.

```bash
PYTHONDONTWRITEBYTECODE=1 uv run python scripts/resolve_assets.py --language <language> --framework <framework> --task <task>
PYTHONDONTWRITEBYTECODE=1 uv run python scripts/detect_runtime_context.py --root <user-project-root> --files <changed files> --requirement "<requirement>" --task <task>
```

`resolve_assets.py` may omit `--task` only when a concrete `--topic` is
provided. Run `detect_runtime_context.py` only when a concrete file list exists.

### Fallback when the scripts cannot run

If a command fails or returns no active assets, do not continue without
standards. Use this fixed file list and report that fallback was used:

- always load `core/methodology.md` and `core/routing-rules.md`
- for review/cr also load `core/review-checklist.md`
- for refactor also load `core/refactor-guidelines.md`
- load `languages/<language>/overview.md`. It is only an index: then read every
  `language_guideline` file in its `Active Assets` table
- when a supported framework is known, load exactly one of
  `frameworks/fastapi/guidelines.md`, `frameworks/gin/guidelines.md`,
  `frameworks/nextjs/guidelines.md`, `frameworks/react/guidelines.md`, or
  `frameworks/spring/guidelines.md`
- find cases through `cases/INDEX.md`
- if a needed topic is missing, report the topic, language, framework, and task
  as a catalog gap

In fallback mode, cite rules as `<asset file>#<number>` from the
`## 来源证据` section of each asset file.

## Behavior boundary

Behavior correctness is not proven by this skill. It must be guaranteed by
manual test cases, QA, integration tests, business acceptance, or another
external verification flow. The skill only records whether that behavior
evidence was provided and reviews contract compliance against code/static
evidence plus the provided behavior evidence.

## Output Requirements

For runtime tasks, the response includes:

- the identified language, framework, and task type
- the rules applied, cited by `rule_id` next to the code decision or review
  finding each one supports; a finding with no matching rule must say
  "no matching rule" instead of borrowing a rule that does not cover it
- any example or case the code follows, named by its asset id or case path
- the contract, verification report, and behavior evidence status when code was
  written
- uncertainty or conflict notes if relevant

For load and governance tasks, follow `GOVERNANCE.md`.
