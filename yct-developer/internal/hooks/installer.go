package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/worktree"
)

const (
	ManagedMarker        = "--managed-by yct-developer"
	AGYManagedKey        = "yct-developer"
	AGYTimeoutSec        = 5
	CodexTimeoutSec      = 5
	ClaudeTimeoutSec     = 10
	AGYEditMatcher       = "edit_file|write_file|write_to_file|replace_file_content|multi_replace_file_content|run_command"
	ClaudeEditMatcher    = "Edit|Write|MultiEdit|NotebookEdit|Bash"
	CodexEditMatcher     = "Bash|apply_patch|shell_command|exec_command|write_stdin"
	GitManagedBlockStart = "# >>> yct-developer managed block >>>"
	GitManagedBlockEnd   = "# <<< yct-developer managed block <<<"
	lefthookLocalContent = "# yct-developer managed lefthook-local\npre-commit:\n  commands:\n    yct-developer:\n      run: yct-developer event --host git --event pre-commit --root .\n"
)

var (
	ErrGlobalScopeBlocked   = errors.New("install-hooks --scope global is blocked until Phase 1b pilot gate passes and receives explicit owner approval (DEC-06)")
	ErrCodexDeferredPhase2  = errors.New("codex full hook installation is deferred to Phase 2 (Spike S-2 APPEND-only positional-key trust contract preserved)")
	ErrCodexTrustShiftRisk  = errors.New("refusing Codex hooks.json mutation that would shift positional trust keys of trailing third-party hooks (Spike S-2 APPEND-only contract)")
	ErrOccupiedAGYKey       = errors.New("AGY hooks.json top-level key 'yct-developer' is already occupied by a non-managed hook; refusing to overwrite")
	ErrConcurrentDrift      = errors.New("target hook config file changed on disk during write (SHA-256 drift detected); aborting without overwrite")
	ErrExternalModOnRestore = errors.New("target file was modified externally since backup; refusing blind restore (use --uninstall or merge manually)")
)

// OperationMode selects the install-hooks lifecycle action.
type OperationMode string

const (
	ModeInstall   OperationMode = "install"
	ModeUninstall OperationMode = "uninstall"
	ModeStatus    OperationMode = "status"
)

// ExecutionMode controls whether mutations are written to disk or previewed.
type ExecutionMode string

const (
	ExecApply  ExecutionMode = "apply"
	ExecDryRun ExecutionMode = "dry_run"
)

// ContainmentMode selects doctor-only safety checks.
type ContainmentMode string

const (
	ContainmentStandard        ContainmentMode = ""
	ContainmentAutomaticRepair ContainmentMode = "automatic_repair"
)

// TrustPolicy governs scope gates, explicit lefthook opt-in, and doctor-only containment checks.
type TrustPolicy struct {
	AllowLefthookLocal bool            // explicit opt-in to write lefthook-local.yml
	PilotGatePassed    bool            // must remain false in Phase 1b-2 (DEC-06)
	ClaudeUserJSONPath string          // optional override for ~/.claude.json in isolated tests
	Containment        ContainmentMode // doctor-only containment checks
}

// Options configures install-hooks operations.
type Options struct {
	RepoRoot        string
	Scope           string        // "project" (only allowed in Phase 1b) | "global" (hard-blocked before pilot gate)
	Hosts           []string      // agy, claude, codex, git, trae, trae-cn, auto
	Mode            OperationMode // "" / ModeInstall | ModeUninstall | ModeStatus
	Execution       ExecutionMode // "" / ExecApply | ExecDryRun
	RestorePath     string
	SnapshotPath    string // optional stable snapshot path embedded in managed commands
	Trust           TrustPolicy
	BeforeWriteHook func(targetPath string) // optional test seam to simulate concurrent external drift
}

func (o Options) isUninstall() bool {
	return o.Mode == ModeUninstall
}

func (o Options) isDryRun() bool {
	return o.Execution == ExecDryRun
}

func (o Options) isAutomaticRepair() bool {
	return o.Trust.Containment == ContainmentAutomaticRepair
}

type hostApplySpec struct {
	needsLocalExclude bool
	apply             func(context.Context, Options) (HostActionResult, error)
}

var hostApplyRegistry = map[string]hostApplySpec{
	"trae":    {apply: func(_ context.Context, opts Options) (HostActionResult, error) { return applyTrae(opts) }},
	"trae-cn": {apply: func(_ context.Context, opts Options) (HostActionResult, error) { return applyTrae(opts) }},
	"agy":     {needsLocalExclude: true, apply: applyAGYWithContext},
	"claude":  {needsLocalExclude: true, apply: applyClaude},
	"git":     {apply: applyGit},
	"codex":   {needsLocalExclude: true, apply: applyCodexWithContext},
}

// HostActionResult records the outcome of installing/uninstalling/previewing one host.
type HostActionResult struct {
	Host             string `json:"host"`
	TargetPath       string `json:"target_path"`
	Action           string `json:"action"` // installed | uninstalled | dry_run | skipped | refused
	BackupPath       string `json:"backup_path,omitempty"`
	SanitizedDiff    string `json:"sanitized_diff,omitempty"`
	GitHookEffective *bool  `json:"git_hook_effective,omitempty"`
	GitHookManager   string `json:"git_hook_manager,omitempty"`
	Detail           string `json:"detail,omitempty"`
}

// StatusReport reports real installation, Git hook effectiveness, and Claude workspace trust state.
type StatusReport struct {
	TraeInstalled         bool                            `json:"trae_installed"`
	TraeConfigPath        string                          `json:"trae_config_path"`
	TraeEnforcement       string                          `json:"trae_enforcement"`
	RepoRoot              string                          `json:"repo_root"`
	AGYInstalled          bool                            `json:"agy_installed"`
	AGYConfigPath         string                          `json:"agy_config_path"`
	ClaudeInstalled       bool                            `json:"claude_installed"`
	ClaudeConfigPath      string                          `json:"claude_config_path"`
	ClaudeWorkspaceTrust  bool                            `json:"claude_workspace_trusted"`
	ClaudeTrustDetail     string                          `json:"claude_trust_detail"`
	CodexInstalled        bool                            `json:"codex_installed"`
	CodexConfigPath       string                          `json:"codex_config_path"`
	CodexCLIAvailable     bool                            `json:"codex_cli_available"`
	CodexNativeHookNote   string                          `json:"codex_native_hook_note,omitempty"`
	GitHookEffective      bool                            `json:"git_hook_effective"`
	GitHookManager        string                          `json:"git_hook_manager"`
	GitHooksDir           string                          `json:"git_hooks_dir"`
	GitEffectivePreCommit string                          `json:"git_effective_pre_commit"`
	CodexContract         eventbus.CodexHookTrustContract `json:"codex_trust_contract"`
	Notes                 []string                        `json:"notes,omitempty"`
}

// BackupMeta records post-install digest alongside backup file to prevent blind restore over external edits.
type BackupMeta struct {
	TargetPath        string `json:"target_path"`
	BackupPath        string `json:"backup_path"`
	PreInstallSHA256  string `json:"pre_install_sha256"`
	PostInstallSHA256 string `json:"post_install_sha256"`
	CreatedAt         string `json:"created_at"`
}

type claudeEventSpec struct {
	Event   string
	Matcher string
}

func claudeManagedEvents() []claudeEventSpec {
	return []claudeEventSpec{
		{Event: "SessionStart", Matcher: ""},
		{Event: "UserPromptSubmit", Matcher: ""},
		{Event: "PreToolUse", Matcher: ClaudeEditMatcher},
		{Event: "PostToolUse", Matcher: ClaudeEditMatcher},
		{Event: "PostToolUseFailure", Matcher: ClaudeEditMatcher}, // Spike S-3 mandatory!
		{Event: "Stop", Matcher: ""},
	}
}

type codexEventSpec struct {
	Event   string
	Matcher string
}

func codexManagedEvents() []codexEventSpec {
	return []codexEventSpec{
		{Event: "SessionStart", Matcher: ""},
		{Event: "UserPromptSubmit", Matcher: ""},
		{Event: "PreToolUse", Matcher: CodexEditMatcher},
		{Event: "PostToolUse", Matcher: CodexEditMatcher},
		{Event: "Stop", Matcher: ""},
	}
}

// Apply executes install-hooks according to opts.
func Apply(ctx context.Context, opts Options) ([]HostActionResult, error) {
	if err := normalizeApplyOptions(&opts); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.RestorePath) != "" {
		return applyRestoreBackup(ctx, opts)
	}
	hosts, err := resolveApplyHosts(ctx, &opts)
	if err != nil || len(hosts) == 0 {
		return []HostActionResult{}, err
	}
	if err := prepareApplyHostGuards(ctx, opts, hosts); err != nil {
		return nil, err
	}
	return runApplyHosts(ctx, opts, hosts)
}

func normalizeApplyOptions(opts *Options) error {
	if strings.TrimSpace(opts.RepoRoot) == "" {
		opts.RepoRoot = "."
	}
	absRoot, err := filepath.Abs(opts.RepoRoot)
	if err != nil {
		return fmt.Errorf("resolve hook repository root: %w", err)
	}
	opts.RepoRoot = absRoot
	if strings.TrimSpace(opts.SnapshotPath) != "" {
		path, err := resolveSnapshotPath(opts.RepoRoot, opts.SnapshotPath)
		if err != nil {
			return err
		}
		opts.SnapshotPath = path
	}
	scope := strings.ToLower(strings.TrimSpace(opts.Scope))
	if scope == "" {
		scope = "project"
	}
	if scope == "global" && !opts.Trust.PilotGatePassed {
		return ErrGlobalScopeBlocked
	}
	if scope != "project" && scope != "global" {
		return fmt.Errorf("invalid --scope %q (want project|global)", opts.Scope)
	}
	return nil
}

func applyRestoreBackup(ctx context.Context, opts Options) ([]HostActionResult, error) {
	if opts.isDryRun() {
		return nil, errors.New("--dry-run cannot be combined with --restore")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	res, rErr := restoreBackup(opts)
	return []HostActionResult{res}, rErr
}

func resolveApplyHosts(ctx context.Context, opts *Options) ([]string, error) {
	hosts := opts.Hosts
	for _, h := range hosts {
		if strings.EqualFold(strings.TrimSpace(h), "auto") {
			if len(hosts) != 1 {
				return nil, errors.New("--hosts auto must be used alone")
			}
			opts.Trust.Containment = ContainmentAutomaticRepair
			return DetectedHosts(ctx, opts.RepoRoot), nil
		}
	}
	if len(hosts) == 0 {
		return []string{"agy", "claude", "git"}, nil
	}
	return hosts, nil
}

func prepareApplyHostGuards(ctx context.Context, opts Options, hosts []string) error {
	if opts.isAutomaticRepair() && !opts.isUninstall() {
		for _, h := range hosts {
			if err := CheckAutomaticRepair(ctx, opts.RepoRoot, strings.ToLower(strings.TrimSpace(h))); err != nil {
				return err
			}
		}
	}
	if opts.isDryRun() || opts.isUninstall() {
		return nil
	}
	if !hostsNeedLocalExclude(hosts) {
		return nil
	}
	excludeHosts := hosts
	if !opts.isAutomaticRepair() {
		excludeHosts = []string{"agy", "claude", "codex"}
	}
	return ensureManagedJSONExcludes(ctx, opts.RepoRoot, excludeHosts)
}

func hostsNeedLocalExclude(hosts []string) bool {
	for _, rawH := range hosts {
		if spec, ok := hostApplyRegistry[strings.ToLower(strings.TrimSpace(rawH))]; ok && spec.needsLocalExclude {
			return true
		}
	}
	return false
}

func runApplyHosts(ctx context.Context, opts Options, hosts []string) ([]HostActionResult, error) {
	results := make([]HostActionResult, 0, len(hosts))
	for _, rawH := range hosts {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		h := strings.ToLower(strings.TrimSpace(rawH))
		if h == "" {
			continue
		}
		spec, ok := hostApplyRegistry[h]
		if !ok {
			return results, fmt.Errorf("unsupported host %q (supported: agy, claude, codex, git, trae, trae-cn, auto)", h)
		}
		r, err := spec.apply(ctx, opts)
		if err != nil {
			return results, err
		}
		results = append(results, r)
	}
	return results, nil
}

func resolveSnapshotPath(repoRoot, raw string) (string, error) {
	path := strings.TrimSpace(raw)
	if path == "" {
		return "", nil
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(repoRoot, path)
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve snapshot path %q: %w", raw, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read snapshot %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("snapshot %s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read snapshot %s: %w", path, err)
	}
	if _, err := tokenize.DecodeSnapshotJSON(data); err != nil {
		return "", fmt.Errorf("decode snapshot %s: %w", path, err)
	}
	return path, nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func firstSnapshotArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

func managedCommand(host, event, snapshot string) string {
	cmd := fmt.Sprintf("yct-developer event --host %s --event %s", host, event)
	if strings.TrimSpace(snapshot) != "" {
		cmd += " --snapshot " + shellQuote(snapshot)
	}
	return cmd + " " + ManagedMarker
}

func ensureManagedJSONExcludes(ctx context.Context, repoRoot string, hosts []string) error {
	for _, rel := range ManagedExcludes(hosts) {
		if _, err := worktree.EnsureGitInfoExclude(ctx, repoRoot, rel); err != nil {
			return fmt.Errorf("exclude %s from Git: %w", rel, err)
		}
	}
	return nil
}

// Status inspects project-level hooks, Git hooks path effectiveness, and Claude workspace trust (read-only).
func Status(ctx context.Context, opts Options) (StatusReport, error) {
	absRoot, err := filepath.Abs(opts.RepoRoot)
	if err != nil {
		absRoot = opts.RepoRoot
	}
	rep := StatusReport{
		TraeConfigPath:   filepath.Join(absRoot, ".trae", "rules", "project_rules.md"),
		TraeEnforcement:  "instructions_only",
		RepoRoot:         absRoot,
		AGYConfigPath:    filepath.Join(absRoot, ".agents", "hooks.json"),
		ClaudeConfigPath: filepath.Join(absRoot, ".claude", "settings.local.json"),
		CodexConfigPath:  filepath.Join(absRoot, ".codex", "hooks.json"),
		CodexContract:    eventbus.DefaultCodexTrustContract(),
	}
	populateTraeStatus(absRoot, &rep)
	if err := populateAGYStatus(&rep); err != nil {
		return rep, err
	}
	populateClaudeAndCodexStatus(absRoot, opts, &rep)
	if err := populateGitStatus(ctx, absRoot, &rep); err != nil {
		return rep, err
	}
	return rep, nil
}

func populateTraeStatus(absRoot string, rep *StatusReport) {
	if validateProjectHookTarget(absRoot, rep.TraeConfigPath) != nil {
		return
	}
	raw, err := os.ReadFile(rep.TraeConfigPath)
	if err != nil {
		return
	}
	a, b, e := traeRange(string(raw))
	rep.TraeInstalled = e == nil && a >= 0 && string(raw[a:b]) == traeBlock()
	if e != nil {
		rep.Notes = append(rep.Notes, e.Error())
	}
}

func populateAGYStatus(rep *StatusReport) error {
	raw, rErr := os.ReadFile(rep.AGYConfigPath)
	if rErr != nil {
		return nil
	}
	var m map[string]any
	if decodeHookObject(raw, &m) != nil {
		return nil
	}
	v, ok := m[AGYManagedKey]
	if !ok {
		return nil
	}
	managed, err := isManagedAGYEntry(v)
	if err != nil {
		return fmt.Errorf("identify managed AGY hooks in %s: %w", rep.AGYConfigPath, err)
	}
	rep.AGYInstalled = managed
	return nil
}

func populateClaudeAndCodexStatus(absRoot string, opts Options, rep *StatusReport) {
	if raw, rErr := os.ReadFile(rep.ClaudeConfigPath); rErr == nil {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil && claudeConfigHasManagedHandlers(m) {
			rep.ClaudeInstalled = true
		}
	}
	trusted, trustDetail := checkClaudeWorkspaceTrust(absRoot, opts.Trust.ClaudeUserJSONPath)
	rep.ClaudeWorkspaceTrust = trusted
	rep.ClaudeTrustDetail = trustDetail
	if !trusted {
		rep.Notes = append(rep.Notes, "Claude workspace not yet trusted; start interactive `claude` once in this repo and accept Trust dialog for project hooks to run.")
	}
	if raw, rErr := os.ReadFile(rep.CodexConfigPath); rErr == nil {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil && codexConfigHasManagedHandlers(m) {
			rep.CodexInstalled = true
		}
	}
	if _, lookErr := exec.LookPath("codex"); lookErr == nil {
		rep.CodexCLIAvailable = true
	}
	if rep.CodexInstalled {
		rep.CodexNativeHookNote = "Native .codex/hooks.json installed (APPEND-only; requires Codex hook trust approval, never passes --dangerously-bypass-hook-trust). For non-interactive `codex exec` or untrusted runs, use `yct-developer wrap codex -- <args...>`."
	} else {
		rep.CodexNativeHookNote = "Native .codex/hooks.json not installed. Run `yct-developer install-hooks --hosts codex` for interactive Codex hooks, or `yct-developer wrap codex -- <args...>` for non-interactive `codex exec` enforcement."
	}
	rep.Notes = append(rep.Notes, rep.CodexNativeHookNote)
}

func populateGitStatus(ctx context.Context, absRoot string, rep *StatusReport) error {
	resolved, gErr := worktree.ResolveGitHooksPath(ctx, absRoot)
	if gErr != nil {
		if errors.Is(gErr, worktree.ErrNotGitRepository) {
			rep.GitHookManager = "non_git"
			rep.GitHookEffective = false
			return nil
		}
		return gErr
	}
	rep.GitHookManager = string(resolved.Manager)
	rep.GitHooksDir = resolved.HooksDir
	rep.GitEffectivePreCommit = resolved.EffectivePreCommit
	if resolved.Manager == worktree.HookManagerLefthook {
		lhLocal := filepath.Join(absRoot, "lefthook-local.yml")
		if raw, rErr := os.ReadFile(lhLocal); rErr == nil && string(raw) == lefthookLocalContent {
			rep.GitHookEffective = true
		} else {
			rep.GitHookEffective = false
			rep.Notes = append(rep.Notes, "Lefthook detected; blind write to .git/hooks refused. Pass --lefthook-local or integrate yct-developer into lefthook-local.yml.")
		}
		return nil
	}
	if raw, rErr := os.ReadFile(resolved.EffectivePreCommit); rErr == nil {
		start, _, markerErr := gitManagedRange(string(raw))
		rep.GitHookEffective = markerErr == nil && start >= 0
		if markerErr != nil {
			rep.Notes = append(rep.Notes, "Git hook ineffective: "+markerErr.Error())
		}
	}
	return nil
}
