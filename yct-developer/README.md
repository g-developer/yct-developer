# yct-developer

Native Go single-binary Pre / In / Post staged engineering gate & rule engine, built to work cleanly alongside `yct-ca` (`prior`, `CodeGraph`, `Serena`), Qdrant hybrid rule retrieval (`top_k: 10`, `max_top_k: 16`), and throttled local Go verification.

## Quick Start

```bash
# Build & install single binary
env GOMAXPROCS=2 nice -n 15 go build -p=2 -o ~/.local/bin/yct-developer ./cmd/yct-developer

# Initialize default ~/.yct-dev/policy.yaml (top_k=10, max_top_k=16)
yct-developer init --global

# Validate merged policy (global + project .yct-dev/policy.yaml)
yct-developer policy validate --root /path/to/repo

# Pre-Flight gate (draft + yct-ca prior + CodeGraph callers/impact + Top-10 rules)
yct-developer pre --root /path/to/repo --plan draft.yaml --session s1

# In-Flight hook (Go AST checks + Serena directives + Top-10 rules)
yct-developer hook --root /path/to/repo --file pkg/foo/bar.go --session s1

# Post-Flight gate (Plan-vs-Code drift + diff AST audit + throttled build/vet/test/targeted -race)
yct-developer post --root /path/to/repo --plan latest --session s1
```

## Readiness and targeted repair

```bash
yct-developer doctor --root /path/to/repo --json
yct-developer doctor --root /path/to/repo --check-python-catalog --skill-source /path/to/trusted/yct-developer --json
yct-developer doctor --root /path/to/repo --fix --dry-run --json
yct-developer doctor --root /path/to/repo --fix --json \
  --snapshot-source /path/to/accepted-release/catalog/cards-v2.snapshot.json \
  --check-python-catalog --skill-source /path/to/trusted/yct-developer
yct-developer install-hooks --root /path/to/repo --hosts auto --dry-run --json
yct-developer install-hooks --root /path/to/repo --hosts trae
```

`readiness` reports tool status, executable paths, bounded version probes, PATH
shadowing, policy defaults/errors, Qdrant health and the configured collection,
the stable `$HOME/.local/catalog/cards-v2.snapshot.json` generation, and detected
hosts. Node >=22 and paired JDK >=17 selection are shared with the Phase 3
consumers, including JAVA_HOME, system JDKs and Android Studio JBR. Go probes
set `GOTOOLCHAIN=local`; Python uses an isolated stdlib AST parse. Optional tools
and services do not change the legacy read-only diagnostic exit status. The
explicit `--check-qdrant-schema` option retains its stricter exit semantics.

Ordinary diagnosis and dry-run inspect skill structure only. A valid layout
is `unverified` until you explicitly allow execution with
`--check-python-catalog --skill-source /path/to/trusted/yct-developer`.
This runs the specified skill's Python code with your permissions. It uses
offline `uv run` with an isolated Python 3.11+ environment and checks the local
Go implementation checklist with `--no-index`. The check can create temporary
files and catalog reader leases. It requires POSIX locking. An explicit check
that cannot establish readiness exits 2. A structurally invalid explicit
source also exits 2. See `readiness.python_catalog_by_host` for each host's
selected installation. Only hosts using the verified directory share its result.
Creating a skill link requires this check. Preview defers execution until apply.

Coverage uses one bounded, read-only yct-ca adapter call only when a local
`.codegraph` or `.serena` index/config exists. A strict exit 1 with valid gap or
unverified JSON is reported as a diagnostic, including actionable/boundary
counts and up to eight rows of each kind. Actual execution/decode errors remain
errors. Samples retain bounded Serena/CodeGraph reason fields. Existing
symlinked root paths are compared by resolved identity. Doctor never indexes
automatically.

`--fix` consumes the same `repair_plan` shown by `--fix --dry-run`. Preview
does not install tools, create directories or locks, or write files. Actions
separate `ready`, `needed`, `manual` and `blocked`; apply records `repaired` or
`failed` for each action and continues independent actions. Tool repair uses
known Homebrew formulas or supported Go install fallbacks with explicit argv.
Unavailable trusted installers produce manual prerequisites. For yct-ca and
CodeGraph, these include a command for a recognized local yct-ca installation
script when available, or upstream installation guidance. Remote scripts are
never executed automatically. Changed tools are
re-probed through their actual consumer selector before reporting success.
Manual PATH/JAVA_HOME setup can still be necessary for keg-only packages.

A valid stable snapshot is preserved, including a readable valid symlink.
A missing/corrupt snapshot uses the explicit accepted release source first,
or `catalog/cards-v2.snapshot.json` from a checked installed skill root. Both
require the production decoder; arbitrary project snapshots are not bootstrap
sources. If neither is valid, doctor requests `--snapshot-source` manually.
Replacement is atomic, backs up corrupt contents, and refuses symlinks and
unreadable conflicts.
Pending snapshot repair delays dependent hook previews until validation. Skill
repair reuses valid host-specific global skill locations when the project link
is absent. Otherwise it creates only absent project links to a checked local
skill root, including recognized Claude skill installations; foreign or broken
project paths require a manual merge. Doctor does not modify policy, start
Qdrant, publish collections, grant host trust or enable strict mode.

Host detection uses an executable or a known user configuration/application
directory for Codex, Claude, AGY, Trae and Trae CN. Home-relative evidence requires
an absolute home. AGY includes `~/.gemini/antigravity-cli`; generic `~/.agents`
alone does not identify AGY. Absent hosts report
`not_installed` and receive no config inspection or repair. Git must be the
selected repository. Git readiness reads the effective hook even when its path
is shared. Automatic repair refuses writes outside the repository, including
shared hooks and excludes; project-contained `core.hooksPath` remains eligible
in linked worktrees. Already-present excludes need no write. Automatic install
and preview use the same read-only target preflight. Only selected managed JSON
targets are excluded on doctor/auto paths; legacy explicit installers retain
all six JSON exclude patterns. Malformed, reversed or duplicate Git managed
markers require a manual merge and preserve third-party text. Existing
scope, APPEND-only Codex positional trust, Claude trust, Lefthook, containment,
drift locks and backup protections remain in force. Trust and skill readiness
are reported separately from managed event/snapshot completeness. Detected AGY,
Claude and Codex hosts also report policy Stop mode, a valid current-process
`YCT_STOP_MODE` override, and effective advisory/enforce configuration. This
configuration does not establish hook loading or trust.

`install-hooks --hosts auto` selects detected hosts and returns without applying
anything when the set is empty. Explicit default hosts remain `agy,claude,git`.
`trae` and `trae-cn` share `.trae/rules/project_rules.md`. Their managed marked
instruction block preserves surrounding text and supports preview, status,
idempotent install and owned-block uninstall. Incomplete or duplicate markers
are refused. Trae instructions do **not** provide native hook enforcement.
`--dry-run` without `--fix` is invalid for doctor; installer preview cannot be
combined with restore.
