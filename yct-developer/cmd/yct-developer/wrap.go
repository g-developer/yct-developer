package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
)

// WrapCodexReport captures the end-to-end outcome of `yct-developer wrap codex -- <args...>`.
type WrapCodexReport struct {
	Host             string                    `json:"host"`
	SessionID        string                    `json:"session_id"`
	RepoRoot         string                    `json:"repo_root"`
	StopMode         string                    `json:"stop_mode"`
	CodexBin         string                    `json:"codex_bin"`
	CodexArgs        []string                  `json:"codex_args"`
	PreDecision      string                    `json:"pre_decision"`
	PreReason        string                    `json:"pre_reason,omitempty"`
	PreContext       []string                  `json:"pre_context,omitempty"`
	ChildExecuted    bool                      `json:"child_executed"`
	ChildExitCode    int                       `json:"child_exit_code"`
	ChildStdout      string                    `json:"child_stdout,omitempty"`
	ChildStderr      string                    `json:"child_stderr,omitempty"`
	StopDecision     string                    `json:"stop_decision"`
	StopReason       string                    `json:"stop_reason,omitempty"`
	OpenRequired     int                       `json:"open_required"`
	Obligations      []fsm.TrackBObligationRow `json:"obligations,omitempty"`
	FinalExitCode    int                       `json:"final_exit_code"`
	CapabilityNotice string                    `json:"capability_notice"`
}

func cmdWrap(ctx context.Context, args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Println("usage: yct-developer wrap codex [--root <dir>] [--state-dir <dir>] [--snapshot <path>] [--session <id>] [--stop-mode advisory|enforce] [--allow-deferred] [--max-stop-continuations <n>] [--prompt <text>] [--files <csv>] [--codex-bin <path>] [--json] -- <codex args...>")
		if len(args) == 0 {
			return 1
		}
		return 0
	}
	target := strings.ToLower(strings.TrimSpace(args[0]))
	if target != "codex" {
		fmt.Fprintf(os.Stderr, "wrap: unsupported target %q (supported: codex)\n", target)
		return 2
	}
	return cmdWrapCodex(ctx, args[1:])
}

type wrapCodexConfig struct {
	absRoot   string
	sid       string
	prompt    string
	filesCSV  string
	codexBin  string
	codexArgs []string
	asJSON    bool
	engOpts   fsm.EngineOptions
}

func cmdWrapCodex(ctx context.Context, args []string) int {
	cfg, code, ok := parseWrapCodexConfig(args)
	if !ok {
		return code
	}
	eng, err := fsm.NewEngine(cfg.engOpts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wrap codex: init fsm: %v\n", err)
		return 2
	}
	rep := WrapCodexReport{
		Host:             fsm.HostCodex,
		SessionID:        cfg.sid,
		RepoRoot:         cfg.absRoot,
		CodexBin:         cfg.codexBin,
		CodexArgs:        cfg.codexArgs,
		PreDecision:      "allow",
		StopDecision:     "allow",
		CapabilityNotice: "transparent wrapper mode for non-interactive codex exec (S0/S1/S2 pre-exec + S3/S5 post-exec tiered gate); complements native .codex/hooks.json",
	}
	if blocked, exitCode := runWrapCodexPreChecks(ctx, eng, cfg, &rep); exitCode != 0 || blocked {
		return exitCode
	}
	childOut, childErr, code := execWrapCodexChild(ctx, eng, cfg, &rep)
	if code != 0 {
		return code
	}
	return runWrapCodexPostChecks(ctx, eng, cfg, &rep, childOut, childErr)
}

func parseWrapCodexConfig(args []string) (wrapCodexConfig, int, bool) {
	// Split explicit `--` delimiter so codex flags are never parsed by Go's flag package.
	wrapArgs := args
	var codexArgs []string
	if sep := slices.Index(args, "--"); sep >= 0 {
		wrapArgs = args[:sep]
		codexArgs = args[sep+1:]
	}
	fs := flag.NewFlagSet("wrap codex", flag.ContinueOnError)
	root := fs.String("root", ".", "repository root")
	stateDir := fs.String("state-dir", "", "optional session state directory")
	sessionVersion := sessionVersionFlag(fs)
	snapshot := fs.String("snapshot", "", "optional path to catalog/cards-v2.snapshot.json")
	session := fs.String("session", "", "optional session ID (auto-generated if omitted)")
	stopMode := fs.String("stop-mode", "advisory", "stop gate mode: advisory | enforce")
	allowDeferred := fs.Bool("allow-deferred", false, "allow grounded DEFERRED obligations to pass Stop under enforce")
	maxStopCont := fs.Int("max-stop-continuations", 0, "optional Stop continuation ceiling (>0)")
	prompt := fs.String("prompt", "", "optional user prompt text for S1 pre-injection")
	filesCSV := fs.String("files", "", "optional comma-separated target files for S2 pre-edit gate/injection")
	codexBin := fs.String("codex-bin", "codex", "codex executable path or name")
	asJSON := fs.Bool("json", false, "emit structured JSON report")
	if code, ok := parseSubcommandFlags(fs, wrapArgs); !ok {
		return wrapCodexConfig{}, code, false
	}
	if len(codexArgs) == 0 && fs.NArg() > 0 {
		codexArgs = fs.Args()
	}
	// Spike S-2 safety invariant: never allow wrapper to silently inject or forward hook-trust bypass.
	if slices.ContainsFunc(codexArgs, isCodexTrustBypassFlag) {
		fmt.Fprintln(os.Stderr, "wrap codex: refusing --dangerously-bypass-hook-trust (violates Spike S-2 trust contract)")
		return wrapCodexConfig{}, 2, false
	}
	absRoot, err := filepath.Abs(*root)
	if err != nil {
		absRoot = *root
	}
	sid := strings.TrimSpace(*session)
	if len(sid) < 4 {
		sid = "wrap-codex-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	engOpts := fsm.EngineOptions{
		RepoRoot:             absRoot,
		StateRoot:            *stateDir,
		SessionVersion:       *sessionVersion,
		SnapshotPath:         *snapshot,
		MaxStopContinuations: *maxStopCont,
	}
	applyExplicitStopFlags(fs, *stopMode, *allowDeferred, &engOpts)
	return wrapCodexConfig{
		absRoot:   absRoot,
		sid:       sid,
		prompt:    *prompt,
		filesCSV:  *filesCSV,
		codexBin:  *codexBin,
		codexArgs: codexArgs,
		asJSON:    *asJSON,
		engOpts:   engOpts,
	}, 0, true
}

func fireWrapCodexEvent(ctx context.Context, eng *fsm.Engine, payload map[string]any) (fsm.ProcessResult, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fsm.ProcessResult{}, err
	}
	res, err := eng.HandleRawEvent(ctx, fsm.HostCodex, "", raw)
	if err == nil && res.LockTimedOut {
		err = fsm.ErrLockTimeout
	}
	return res, err
}

func runWrapCodexPreChecks(ctx context.Context, eng *fsm.Engine, cfg wrapCodexConfig, rep *WrapCodexReport) (bool, int) {
	// 1. Pre-exec S0: SessionStart (captures baseline dirty files & worktree SHA).
	if _, err := fireWrapCodexEvent(ctx, eng, map[string]any{
		"hook_event_name": "SessionStart",
		"session_id":      cfg.sid,
		"cwd":             cfg.absRoot,
		"source":          "wrap_codex",
	}); err != nil {
		fmt.Fprintf(os.Stderr, "wrap codex: S0 SessionStart failed: %v\n", err)
		return false, 2
	}
	// 2. Pre-exec S1: UserPromptSubmit (if prompt supplied or inferred from codex exec args).
	effPrompt := strings.TrimSpace(cfg.prompt)
	if effPrompt == "" {
		effPrompt = inferCodexPromptFromArgs(cfg.codexArgs)
	}
	if effPrompt != "" {
		s1Res, err := fireWrapCodexEvent(ctx, eng, map[string]any{
			"hook_event_name": "UserPromptSubmit",
			"session_id":      cfg.sid,
			"cwd":             cfg.absRoot,
			"prompt":          effPrompt,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "wrap codex: S1 UserPromptSubmit failed: %v\n", err)
			return false, 2
		}
		rep.PreContext = append(rep.PreContext, s1Res.HostOutput.InjectMessages...)
	}
	// 3. Pre-exec S2: PreToolUse for explicitly declared target files.
	if blocked, err := runWrapCodexPreToolUse(ctx, eng, cfg, rep); err != nil {
		fmt.Fprintf(os.Stderr, "wrap codex: S2 PreToolUse failed: %v\n", err)
		return false, 2
	} else if blocked {
		return true, 2
	}
	if !cfg.asJSON && len(rep.PreContext) > 0 {
		fmt.Fprintf(os.Stderr, "[yct-developer wrap codex pre-context]\n%s\n", strings.Join(rep.PreContext, "\n\n"))
	}
	// Recheck authority before launching the child, including after pre-edit.
	if _, _, err := eng.Store().LoadReadOnly(fsm.HostCodex, cfg.sid, eng.RepoHash()); err != nil {
		fmt.Fprintf(os.Stderr, "wrap codex: pre-exec session: %v\n", err)
		return false, 2
	}
	return false, 0
}

func runWrapCodexPreToolUse(ctx context.Context, eng *fsm.Engine, cfg wrapCodexConfig, rep *WrapCodexReport) (bool, error) {
	preFiles := splitCSV(cfg.filesCSV)
	if len(preFiles) == 0 {
		return false, nil
	}
	var patchBuf strings.Builder
	patchBuf.WriteString("*** Begin Patch\n")
	for _, f := range preFiles {
		patchBuf.WriteString("*** Update File: ")
		patchBuf.WriteString(f)
		patchBuf.WriteString("\n")
	}
	patchBuf.WriteString("*** End Patch\n")
	s2Res, err := fireWrapCodexEvent(ctx, eng, map[string]any{
		"hook_event_name":       "PreToolUse",
		"session_id":            cfg.sid,
		"cwd":                   cfg.absRoot,
		"workspace_cwd":         cfg.absRoot,
		"tool_name":             "apply_patch",
		"tool_target_is_remote": false,
		"tool_input": map[string]any{
			"command": patchBuf.String(),
		},
	})
	if err != nil {
		return false, err
	}
	rep.PreContext = append(rep.PreContext, s2Res.HostOutput.InjectMessages...)
	if s2Res.HostOutput.Decision == "deny" {
		rep.PreDecision = "deny"
		rep.PreReason = s2Res.HostOutput.Reason
		rep.StopDecision = "block"
		rep.StopReason = s2Res.HostOutput.Reason
		rep.FinalExitCode = 2
		emitWrapCodexReport(*rep, cfg.asJSON)
		return true, nil
	}
	return false, nil
}

func execWrapCodexChild(ctx context.Context, eng *fsm.Engine, cfg wrapCodexConfig, rep *WrapCodexReport) (string, string, int) {
	cmd := exec.CommandContext(ctx, cfg.codexBin, cfg.codexArgs...)
	cmd.Dir = cfg.absRoot
	selectedVersion := fsm.SessionExpand
	if eng.Store().Version() == fsm.SessionV3 {
		selectedVersion = fsm.SessionV3
	}
	childStateRoot, err := filepath.Abs(eng.Store().StateRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wrap codex: session directory: %v\n", err)
		return "", "", 2
	}
	cmd.Env = append(os.Environ(), fsm.SessionVersionEnv+"="+selectedVersion, "YCT_DEV_STATE_DIR="+childStateRoot)
	if len(rep.PreContext) > 0 {
		cmd.Env = append(cmd.Env, "YCT_WRAP_PRE_CONTEXT="+strings.Join(rep.PreContext, "\n\n"))
	}
	var childOut, childErr bytes.Buffer
	if cfg.asJSON {
		cmd.Stdout = &childOut
		cmd.Stderr = &childErr
	} else {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Stdin = os.Stdin
	}
	runErr := cmd.Run()
	rep.ChildExecuted = true
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			fmt.Fprintf(os.Stderr, "wrap codex: exec %q failed: %v\n", cfg.codexBin, runErr)
			return "", "", 2
		}
		rep.ChildExitCode = exitErr.ExitCode()
	}
	if cfg.asJSON {
		rep.ChildStdout = childOut.String()
		rep.ChildStderr = childErr.String()
	}
	return childOut.String(), childErr.String(), 0
}

func runWrapCodexPostChecks(ctx context.Context, eng *fsm.Engine, cfg wrapCodexConfig, rep *WrapCodexReport, childOut, childErr string) int {
	// 5. Post-exec S3: PostToolUse Bash triggers bounded worktree scan across all modified files.
	cmdSummary := strings.TrimSpace(cfg.codexBin + " " + strings.Join(cfg.codexArgs, " "))
	respCombined := strings.TrimSpace(childErr + "\n" + childOut)
	if _, postErr := fireWrapCodexEvent(ctx, eng, map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      cfg.sid,
		"cwd":             cfg.absRoot,
		"tool_name":       "Bash",
		"tool_input": map[string]any{
			"command": cmdSummary,
		},
		"tool_response": respCombined,
	}); postErr != nil {
		rep.ChildStderr = strings.TrimSpace(rep.ChildStderr + "\nyct-developer post-exec hook: " + postErr.Error())
	}

	// 6. Post-exec S5: Stop triggers full cross-language worktree reconciliation + tiered enforce gate.
	s5Res, err := fireWrapCodexEvent(ctx, eng, map[string]any{
		"hook_event_name":  "Stop",
		"session_id":       cfg.sid,
		"cwd":              cfg.absRoot,
		"stop_hook_active": false,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "wrap codex: S5 Stop failed: %v\n", err)
		return 2
	}
	st, found, loadErr := eng.Store().LoadReadOnly(fsm.HostCodex, cfg.sid, eng.RepoHash())
	if loadErr != nil {
		fmt.Fprintf(os.Stderr, "wrap codex: post-Stop session: %v\n", loadErr)
		return 2
	}
	if found {
		rep.StopMode = st.StopGuard.StopMode
		rep.OpenRequired = st.SyncOpenRequiredCount()
		rep.Obligations = st.TrackBObligations(true)
	}
	rep.StopDecision = s5Res.HostOutput.Decision
	if rep.StopDecision == "" {
		rep.StopDecision = "allow"
	}
	rep.StopReason = s5Res.HostOutput.Reason
	if rep.StopReason == "" {
		rep.StopReason = s5Res.HostOutput.StopAdvisory
	}
	if rep.StopDecision == "block" {
		rep.FinalExitCode = 2
	} else {
		rep.FinalExitCode = rep.ChildExitCode
	}
	emitWrapCodexReport(*rep, cfg.asJSON)
	return rep.FinalExitCode
}

func emitWrapCodexReport(rep WrapCodexReport, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	if rep.StopDecision == "block" {
		fmt.Fprintf(os.Stderr, "\n[yct-developer wrap codex BLOCKED] session=%s stop_mode=%s open_required=%d\n%s\n",
			rep.SessionID, rep.StopMode, rep.OpenRequired, rep.StopReason)
	} else if strings.TrimSpace(rep.StopReason) != "" {
		fmt.Fprintf(os.Stderr, "\n[yct-developer wrap codex summary] session=%s stop_mode=%s open_required=%d\n%s\n",
			rep.SessionID, rep.StopMode, rep.OpenRequired, rep.StopReason)
	}
}

var codexValueFlags = map[string]bool{
	"-m":                    true,
	"--model":               true,
	"-C":                    true,
	"--cd":                  true,
	"-c":                    true,
	"--config":              true,
	"-p":                    true,
	"--profile":             true,
	"-s":                    true,
	"--sandbox":             true,
	"-o":                    true,
	"--output-last-message": true,
}

func isCodexTrustBypassFlag(arg string) bool {
	return arg == "--dangerously-bypass-hook-trust" || strings.HasPrefix(arg, "--dangerously-bypass-hook-trust=")
}

func inferCodexPromptFromArgs(args []string) string {
	// Skip leading subcommand like `exec` and flags; pick trailing non-flag prompt string if present.
	start := 0
	if len(args) > 0 && (args[0] == "exec" || args[0] == "e") {
		start = 1
	}
	var positionals []string
	skipNext := false
	for i := start; i < len(args); i++ {
		a := args[i]
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(a, "-") {
			// Common flags taking a value argument.
			if codexValueFlags[a] {
				skipNext = true
			}
			continue
		}
		positionals = append(positionals, a)
	}
	if len(positionals) == 0 {
		return ""
	}
	return strings.TrimSpace(strings.Join(positionals, " "))
}
