package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/hooks"
)

type installHooksConfig struct {
	opts       hooks.Options
	statusOnly bool
	dryRun     bool
	asJSON     bool
	emptyAuto  bool
}

func cmdInstallHooks(ctx context.Context, args []string) int {
	cfg, code, ok := parseInstallHooksConfig(ctx, args)
	if !ok {
		return code
	}
	if cfg.emptyAuto {
		if cfg.asJSON {
			fmt.Println("[]")
		} else {
			fmt.Println("No installed hosts or applicable Git repository detected.")
		}
		return 0
	}
	if cfg.statusOnly {
		return runInstallHooksStatus(ctx, cfg.opts, cfg.asJSON)
	}
	results, err := hooks.Apply(ctx, cfg.opts)
	if err != nil {
		return emitInstallHooksApplyError(err, results, cfg.asJSON)
	}
	if cfg.asJSON {
		if err := encodeStdoutJSON(true, results); err != nil {
			return 1
		}
		return 0
	}
	printInstallHooksResults(results, cfg.dryRun)
	return 0
}

func parseInstallHooksConfig(ctx context.Context, args []string) (installHooksConfig, int, bool) {
	var cfg installHooksConfig
	fs := flag.NewFlagSet("install-hooks", flag.ContinueOnError)
	scope := fs.String("scope", "project", "installation scope: project (Phase 1b default) | global (blocked before pilot gate)")
	hostsCSV := fs.String("hosts", "agy,claude,git", "comma-separated target hosts: agy,claude,codex,git,trae,trae-cn or auto")
	root := fs.String("root", ".", "repository root")
	snapshot := fs.String("snapshot", "", "stable cards-v2 snapshot path embedded in managed commands")
	fs.BoolVar(&cfg.dryRun, "dry-run", false, "preview managed-path redacted diff without modifying files")
	uninstall := fs.Bool("uninstall", false, "remove only managed yct-developer handlers")
	restorePath := fs.String("restore", "", "version-checked restore from a backup file")
	fs.BoolVar(&cfg.statusOnly, "status", false, "report installation, git_hook_effective, and Claude workspace trust")
	allowLefthook := fs.Bool("lefthook-local", false, "explicitly create lefthook-local.yml when lefthook is detected")
	fs.BoolVar(&cfg.asJSON, "json", false, "emit structured JSON output")
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return cfg, code, false
	}

	hostList := splitCSV(*hostsCSV)
	autoHosts := len(hostList) == 1 && strings.EqualFold(hostList[0], "auto")
	if autoHosts && !cfg.statusOnly && *restorePath == "" && strings.EqualFold(*scope, "project") {
		hostList = hooks.DetectedHosts(ctx, *root)
		if len(hostList) == 0 {
			cfg.emptyAuto = true
			return cfg, 0, true
		}
	}
	cfg.opts = hooks.Options{
		RepoRoot:     *root,
		SnapshotPath: *snapshot,
		Scope:        *scope,
		Hosts:        hostList,
		Mode:         resolveHookInstallMode(cfg.statusOnly, *uninstall),
		Execution:    resolveHookExecMode(cfg.dryRun),
		RestorePath:  *restorePath,
		Trust: hooks.TrustPolicy{
			AllowLefthookLocal: *allowLefthook,
			Containment:        resolveHookContainment(autoHosts),
		},
	}
	return cfg, 0, true
}

func resolveHookInstallMode(statusOnly, uninstall bool) hooks.OperationMode {
	if statusOnly {
		return hooks.ModeStatus
	}
	if uninstall {
		return hooks.ModeUninstall
	}
	return hooks.ModeInstall
}

func resolveHookExecMode(dryRun bool) hooks.ExecutionMode {
	if dryRun {
		return hooks.ExecDryRun
	}
	return hooks.ExecApply
}

func resolveHookContainment(autoHosts bool) hooks.ContainmentMode {
	if autoHosts {
		return hooks.ContainmentAutomaticRepair
	}
	return hooks.ContainmentStandard
}

func runInstallHooksStatus(ctx context.Context, opts hooks.Options, asJSON bool) int {
	rep, err := hooks.Status(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "install-hooks --status failed: %v\n", err)
		return 2
	}
	if asJSON {
		if err := encodeStdoutJSON(true, rep); err != nil {
			return 1
		}
		return 0
	}
	fmt.Printf("[install-hooks status] root=%s agy=%v claude=%v claude_trusted=%v codex=%v codex_cli=%v git_hook_effective=%v (manager=%s)\n",
		rep.RepoRoot, rep.AGYInstalled, rep.ClaudeInstalled, rep.ClaudeWorkspaceTrust, rep.CodexInstalled, rep.CodexCLIAvailable, rep.GitHookEffective, rep.GitHookManager)
	if rep.CodexNativeHookNote != "" {
		fmt.Printf("  codex_boundary: %s\n", rep.CodexNativeHookNote)
	}
	fmt.Printf("  trae: installed=%v enforcement=%s path=%s\n", rep.TraeInstalled, rep.TraeEnforcement, rep.TraeConfigPath)
	for _, n := range rep.Notes {
		fmt.Printf("  note: %s\n", n)
	}
	return 0
}

func emitInstallHooksApplyError(err error, results []hooks.HostActionResult, asJSON bool) int {
	if asJSON {
		if encErr := encodeStdoutJSON(true, map[string]any{"error": err.Error(), "results": results}); encErr != nil {
			fmt.Fprintf(os.Stderr, "install-hooks encode error: %v\n", encErr)
		}
	} else {
		fmt.Fprintf(os.Stderr, "install-hooks failed: %v\n", err)
	}
	return 2
}

func printInstallHooksResults(results []hooks.HostActionResult, dryRun bool) {
	for _, r := range results {
		fmt.Printf("[%s] action=%s target=%s", r.Host, r.Action, r.TargetPath)
		if r.GitHookEffective != nil {
			fmt.Printf(" git_hook_effective=%v manager=%s", *r.GitHookEffective, r.GitHookManager)
		}
		if r.BackupPath != "" {
			fmt.Printf(" backup=%s", r.BackupPath)
		}
		if r.Detail != "" {
			fmt.Printf(" (%s)", r.Detail)
		}
		fmt.Println()
		if dryRun && strings.TrimSpace(r.SanitizedDiff) != "" {
			fmt.Print(r.SanitizedDiff)
		}
	}
}
