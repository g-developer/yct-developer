package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/cmd/yct-developer/doctor"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"gopkg.in/yaml.v3"
)

// version and revision can be overridden at link time via:
//
//	go build -ldflags "-X main.version=2.0.0 -X main.revision=$(git rev-parse --short=12 HEAD)" ./cmd/yct-developer
var (
	version  = "2.0.0-dev"
	revision = ""
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	sub := os.Args[1]
	args := os.Args[2:]
	ctx := context.Background()

	commandRegistry := map[string]func(context.Context, []string) int{
		"version":                        cmdVersion,
		"-v":                             cmdVersion,
		"--version":                      cmdVersion,
		"init":                           func(_ context.Context, a []string) int { return cmdInit(a) },
		"policy":                         func(_ context.Context, a []string) int { return cmdPolicy(a) },
		"pre":                            cmdPre,
		"hook":                           cmdHook,
		"in":                             cmdHook,
		"post":                           cmdPost,
		"review":                         cmdReview,
		"cr":                             cmdReview,
		"doctor":                         func(c context.Context, a []string) int { return doctor.Run(c, a, version, buildRevision()) },
		"event":                          cmdEvent,
		"install-hooks":                  cmdInstallHooks,
		"obligations":                    cmdObligations,
		"wrap":                           cmdWrap,
		"telemetry":                      cmdTelemetry,
		"session":                        cmdSession,
		"deep-audit":                     cmdDeepAudit,
		"explain":                        func(_ context.Context, a []string) int { return cmdExplain(a) },
		"internal-fingerprint-producers": cmdInternalFingerprintProducers,
		"internal-tokenize":              func(_ context.Context, a []string) int { return cmdInternalTokenize(a) },
		"-h":                             cmdHelp,
		"--help":                         cmdHelp,
		"help":                           cmdHelp,
	}
	handler, ok := commandRegistry[sub]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		printUsage()
		os.Exit(1)
	}
	if code := handler(ctx, args); code != 0 {
		os.Exit(code)
	}
}

func cmdVersion(_ context.Context, _ []string) int {
	fmt.Printf("yct-developer %s (rev=%s, native Go, top_k=%d, hard_max_top_k=%d)\n", version, buildRevision(), policy.DefaultTopK, policy.HardMaxTopK)
	return 0
}

func cmdHelp(_ context.Context, _ []string) int {
	printUsage()
	return 0
}

func cmdInternalFingerprintProducers(_ context.Context, args []string) int {
	if len(args) != 0 {
		return 2
	}
	if err := json.NewEncoder(os.Stdout).Encode(fsm.FingerprintProducerIDs()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

func buildRevision() string {
	if r := strings.TrimSpace(revision); r != "" {
		return r
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	rev := ""
	dirty := false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return "dev"
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if dirty {
		return rev + "-dirty"
	}
	return rev
}

func printUsage() {
	fmt.Print(`yct-developer - Native Go Pre/In/Post engineering gate & rule engine

Usage:
  yct-developer init [--global] [--root <dir>] [--force]
  yct-developer policy <validate|show> [--root <dir>]
  yct-developer pre --root <dir> --plan <file.yaml|json|-> [--review] [--session <id>] [--snapshot <path>] [--json]
  yct-developer hook [--root <dir>] [--file <path>] [--mode <pre-tool-use|post-tool-use|stop|pre-commit>] [--session <id>] [--json]
  yct-developer post [--root <dir>] [--plan <id|latest>] [--base <ref>] [--pkg <pkg1,pkg2>] [--audit] [--bench] [--skip-exec] [--strict] [--session <id>] [--json] [--pair-out <file> [--pair-with <file>]]
  yct-developer review [--root <dir>] [--base <ref>] [--pkg <pkg1,pkg2>] [--query <text>] [--audit] [--exec] [--strict] [--session <id>] [--json]
  yct-developer event --host <agy|claude|codex|git|ci> [--event <name>] [--root <dir>] [--state-dir <dir>] [--snapshot <path>] [--stop-mode advisory|enforce] [--allow-deferred] [--max-stop-continuations <n>]
  yct-developer install-hooks [--scope project|global] [--hosts agy,claude,codex,git] [--root <dir>] [--snapshot <path>] [--dry-run] [--uninstall] [--restore <bak>] [--status] [--lefthook-local] [--json]
  yct-developer telemetry rotate-key --state-dir <dir>
  yct-developer telemetry label --state-dir <dir> --host <adapter> --root <dir> < native-opportunity.json
  yct-developer telemetry reconcile [--events <jsonl> ...] < independent-window.json
  yct-developer session <status|clear|gc> [--host <h>] [--context <id>] [--root <dir>] [--state-dir <dir>] [--ttl-hours <24>] [--json]
  yct-developer obligations --host <claude|agy|codex> --session <id> [--root <dir>] [--state-dir <dir>] [--open-only] [--resolve <file|->] [--resolve-json <json>] [--json]
  yct-developer wrap codex [--root <dir>] [--state-dir <dir>] [--snapshot <path>] [--session <id>] [--stop-mode advisory|enforce] [--allow-deferred] [--prompt <text>] [--files <csv>] [--codex-bin <path>] [--json] -- <codex args...>
  yct-developer deep-audit [--root <dir>] [--modules <csv>] [--langs <csv>] [--snapshot <path>] [--out-json <file>] [--out-md <file>] [--no-external] [--max-files <n>] [--json] [--pair-out <file> [--pair-with <file>]]
  yct-developer doctor [--root <dir>] [--check-qdrant-schema] [--check-python-catalog --skill-source <trusted-dir>] [--json]
  yct-developer internal-tokenize [--count] [--file <path>] [--text <str>] [--prefix <str>] [--json] [text...]
  yct-developer version
  yct-developer explain --playbook <id> [--root <dir>] [--snapshot <path>]

Go topology:
  in, post, deep-audit: --findings-out <file> [--findings-top C0=10,C1=0]
  post, deep-audit: --topology-out <file> [--topology-module <relative-dir>]
  deep-audit: --semantic-graph-out <file> [--topology-module <relative-dir>]
  pre, in, event: --topology-in <file>
  pre --review: --topology-in <file> --topology-resolutions <file> --topology-review-out <file>
`)
}

func parseSubcommandFlags(fs *flag.FlagSet, args []string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, false
		}
		return 1, false
	}
	return 0, true
}

func splitCSV(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func encodeStdoutJSON(pretty bool, v any) error {
	enc := json.NewEncoder(os.Stdout)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(os.Stderr, "encode stdout json: %v\n", err)
		return err
	}
	return nil
}

func sessionVersionFlag(fs *flag.FlagSet) *string {
	return fs.String("session-version", "", "session persistence: v2.1-expand (default) or P3-V3; overrides "+fsm.SessionVersionEnv)
}

func sessionVersionReport(version string) map[string]string {
	report := map[string]string{"version": version}
	if version == fsm.SessionV3Isolated {
		report["delivery"] = "BLOCKED"
		report["reason"] = "VERSION_MISMATCH"
	}
	return report
}

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	global := fs.Bool("global", false, "write ~/.yct-dev/policy.yaml")
	root := fs.String("root", ".", "project root for <root>/.yct-dev/policy.yaml")
	force := fs.Bool("force", false, "overwrite existing policy.yaml")
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return code
	}

	var target string
	if *global {
		gp, err := policy.GlobalPolicyPath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve global path: %v\n", err)
			return 1
		}
		target = gp
	} else {
		abs, err := filepath.Abs(*root)
		if err != nil {
			abs = *root
		}
		target = policy.ProjectPolicyPath(abs)
	}

	if err := policy.WriteDefault(target, *force); err != nil {
		fmt.Fprintf(os.Stderr, "init failed: %v\n", err)
		return 1
	}
	fmt.Printf("initialized default policy at %s (top_k=%d, max_top_k=%d)\n", target, policy.DefaultTopK, policy.HardMaxTopK)
	return 0
}

func cmdPolicy(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: yct-developer policy <validate|show> [--root <dir>]")
		return 1
	}
	action := args[0]
	if action == "-h" || action == "--help" || action == "help" {
		fmt.Println("usage: yct-developer policy <validate|show> [--root <dir>]")
		return 0
	}
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	root := fs.String("root", ".", "repository root")
	if code, ok := parseSubcommandFlags(fs, args[1:]); !ok {
		return code
	}

	pol, sources, err := policy.LoadEffective(*root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "policy invalid: %v\n", err)
		return 2
	}
	switch action {
	case "validate":
		fmt.Printf("policy OK (mode=%s top_k=%d max_top_k=%d sources=%v)\n",
			pol.Mode, pol.Retrieval.TopK, pol.Retrieval.MaxTopK, sources)
		return 0
	case "show":
		out, err := yaml.Marshal(&pol)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Print(string(out))
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown policy action %q\n", action)
		return 1
	}
}
