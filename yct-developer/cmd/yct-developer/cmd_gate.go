package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/stages"
)

type preCommandOpts struct {
	root                string
	planPath            string
	review              bool
	reqRes              bool
	noState             bool
	session             string
	asJSON              bool
	topologyPath        string
	snapshot            string
	topologyResolutions string
	topologyReviewOut   string
	sessionVersion      string
}

func cmdPre(ctx context.Context, args []string) int {
	opts, code, ok := parsePreCommandOpts(args)
	if !ok {
		return code
	}
	if strings.TrimSpace(opts.planPath) == "" {
		return emitCLIError(policy.StagePreFlight, opts.root, opts.session, "pre requires --plan <file|->", opts.asJSON, 2)
	}
	data, err := readPlanPayload(opts.planPath)
	if err != nil {
		return emitCLIError(policy.StagePreFlight, opts.root, opts.session, fmt.Sprintf("read plan: %v", err), opts.asJSON, 2)
	}
	plan, err := stages.ParsePlan(data)
	if err != nil {
		return emitCLIError(policy.StagePreFlight, opts.root, opts.session, err.Error(), opts.asJSON, 2)
	}
	topology, version, err := preparePreTopology(ctx, opts, plan.TargetFiles)
	if err != nil {
		return emitCLIError(policy.StagePreFlight, opts.root, opts.session, err.Error(), opts.asJSON, 2)
	}
	rep, err := stages.RunPreFlightWithOptions(ctx, opts.root, plan, stages.PreOptions{
		SessionID:          opts.session,
		SnapshotPath:       opts.snapshot,
		Review:             opts.review,
		RequireResolutions: opts.reqRes,
		ReadOnly:           opts.noState,
	}, nil, nil)
	if err != nil {
		return emitCLIError(policy.StagePreFlight, opts.root, opts.session, fmt.Sprintf("pre-flight failed: %v", err), opts.asJSON, 2)
	}
	if err := finalizePreTopology(ctx, opts, topology, version); err != nil {
		return emitCLIError(policy.StagePreFlight, opts.root, opts.session, err.Error(), opts.asJSON, 2)
	}
	printReport(rep, opts.asJSON)
	return rep.ExitCode
}

func parsePreCommandOpts(args []string) (preCommandOpts, int, bool) {
	var o preCommandOpts
	fs := flag.NewFlagSet("pre", flag.ContinueOnError)
	fs.StringVar(&o.root, "root", ".", "repository root")
	fs.StringVar(&o.planPath, "plan", "", "path to Pre-Flight plan YAML/JSON or '-' for stdin")
	fs.BoolVar(&o.review, "review", false, "run Pre-Flight red-team adversarial review & enforce rule_resolutions")
	fs.BoolVar(&o.reqRes, "require-resolutions", false, "require explicit rule_resolutions in balanced mode")
	fs.BoolVar(&o.noState, "no-state", false, "read-only mode without saving plan/session snapshots")
	fs.StringVar(&o.session, "session", "default", "session ID for rule deduplication")
	fs.BoolVar(&o.asJSON, "json", false, "emit JSON output")
	fs.StringVar(&o.topologyPath, "topology-in", "", "consume a verified topology pack for plan files")
	fs.StringVar(&o.snapshot, "snapshot", "", "optional rule snapshot for P3-V3 topology review")
	fs.StringVar(&o.topologyResolutions, "topology-resolutions", "", "read dedicated topology review records")
	fs.StringVar(&o.topologyReviewOut, "topology-review-out", "", "save reviewed topology pack outside the workspace")
	sv := sessionVersionFlag(fs)
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return o, code, false
	}
	o.sessionVersion = *sv
	return o, 0, true
}

func readPlanPayload(planPath string) ([]byte, error) {
	const maxBytes = 4 << 20
	if planPath == "-" {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, maxBytes+1))
		if err == nil && len(data) > maxBytes {
			return nil, fmt.Errorf("plan payload on stdin exceeds 4 MiB limit")
		}
		return data, err
	}
	return os.ReadFile(planPath)
}

func preparePreTopology(ctx context.Context, opts preCommandOpts, targetFiles []string) (*topologyInput, string, error) {
	version := fsm.SessionExpand
	if opts.topologyPath != "" || opts.topologyResolutions != "" || opts.topologyReviewOut != "" {
		var err error
		version, err = fsm.ParseSessionVersion(opts.sessionVersion)
		if err != nil {
			return nil, "", err
		}
	}
	if opts.topologyPath == "" {
		return nil, version, nil
	}
	topology, err := readTopology(ctx, opts.root, opts.topologyPath, opts.snapshot, targetFiles, version)
	topologyDiagnostic(err)
	if topology != nil && !opts.review {
		topology.emit("pre")
	}
	return topology, version, nil
}

func finalizePreTopology(ctx context.Context, opts preCommandOpts, topology *topologyInput, version string) error {
	if opts.review && topology != nil {
		topology.emit("review")
	}
	if opts.topologyResolutions == "" && opts.topologyReviewOut == "" {
		return nil
	}
	var reviewErr error
	if !opts.review || topology == nil || opts.topologyResolutions == "" || opts.topologyReviewOut == "" {
		reviewErr = fmt.Errorf("topology review output requires --review, valid --topology-in, --topology-resolutions and --topology-review-out")
	} else {
		reviewErr = writeTopologyReview(ctx, opts.root, topology, opts.topologyPath, opts.topologyResolutions, opts.topologyReviewOut)
	}
	topologyDiagnostic(reviewErr)
	if version == fsm.SessionV3 && reviewErr != nil {
		return reviewErr
	}
	return nil
}

var hookModeDelegation = map[string][2]string{
	"pre-commit":    {"git", "pre-commit"},
	"post-tool-use": {"claude", "PostToolUse"},
	"stop":          {"claude", "Stop"},
}

type hookCommandOpts struct {
	root           string
	stateDir       string
	sessionVersion string
	file           string
	mode           string
	session        string
	noState        bool
	asJSON         bool
	topologyPath   string
	findings       *findingsOutput
}

func cmdHook(ctx context.Context, args []string) int {
	o, code, ok := parseHookCommandOpts(args)
	if !ok {
		return code
	}
	if !o.findings.prepare(o.root, o.topologyPath) {
		return 2
	}
	if delegatedCode, handled := delegateHookMode(ctx, o); handled {
		return delegatedCode
	}

	opts := stages.HookOptions{
		CaptureFindings: o.findings.out != "",
		TargetFile:      o.file,
		SessionID:       o.session,
		ReadOnly:        o.noState,
	}
	populateHookStdinOptions(o.root, &opts)
	if opts.SessionID == "" {
		opts.SessionID = "default"
	}
	if err := applyHookTopology(ctx, o, opts); err != nil {
		return emitCLIError(policy.StageInFlight, o.root, opts.SessionID, err.Error(), o.asJSON, 2)
	}
	rep, err := stages.RunInFlightWithOptions(ctx, o.root, opts, nil, nil)
	if err != nil {
		return emitCLIError(policy.StageInFlight, o.root, opts.SessionID, fmt.Sprintf("hook failed: %v", err), o.asJSON, 2)
	}
	o.findings.gate(rep)
	printReport(rep, o.asJSON)
	if rep.ExitCode == 2 {
		emitHookBlockStderr(rep)
	}
	return rep.ExitCode
}

func parseHookCommandOpts(args []string) (hookCommandOpts, int, bool) {
	var o hookCommandOpts
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.StringVar(&o.root, "root", ".", "repository root")
	fs.StringVar(&o.stateDir, "state-dir", "", "optional session state directory for delegated events")
	sv := sessionVersionFlag(fs)
	fs.StringVar(&o.file, "file", "", "target file path")
	fs.StringVar(&o.mode, "mode", "", "optional v2 alias mode: pre-tool-use|post-tool-use|stop|pre-commit")
	fs.StringVar(&o.session, "session", "", "session ID")
	fs.BoolVar(&o.noState, "no-state", false, "do not persist session dedup state")
	fs.BoolVar(&o.asJSON, "json", false, "emit JSON output")
	fs.StringVar(&o.topologyPath, "topology-in", "", "consume verified disk topology for explicit Go edit scope")
	o.findings = registerFindingsOutput(fs)
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return o, code, false
	}
	o.sessionVersion = *sv
	return o, 0, true
}

func delegateHookMode(ctx context.Context, o hookCommandOpts) (int, bool) {
	m := strings.ToLower(strings.TrimSpace(o.mode))
	if m == "" || m == "pre-tool-use" {
		return 0, false
	}
	if o.findings.out != "" {
		return emitCLIError(policy.StageInFlight, o.root, o.session, "--findings-out requires the in-flight analysis path", o.asJSON, 2), true
	}
	target, ok := hookModeDelegation[m]
	if !ok {
		return emitCLIError(policy.StageInFlight, o.root, o.session, fmt.Sprintf("unsupported hook --mode %q", o.mode), o.asJSON, 2), true
	}
	return cmdEvent(ctx, []string{"--host", target[0], "--event", target[1], "--root", o.root,
		"--state-dir", o.stateDir, "--session-version", o.sessionVersion}), true
}

func populateHookStdinOptions(root string, opts *stages.HookOptions) {
	info, err := os.Stdin.Stat()
	if err != nil || (info.Mode()&os.ModeCharDevice) != 0 {
		return
	}
	const maxBytes = 4 << 20
	raw, readErr := io.ReadAll(io.LimitReader(os.Stdin, maxBytes+1))
	if readErr != nil {
		opts.PayloadError = fmt.Sprintf("failed to read hook payload from stdin: %v", readErr)
		return
	}
	if len(raw) > maxBytes {
		opts.PayloadError = "hook payload on stdin exceeds 4 MiB size limit; cannot safely validate edit"
		return
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		applyHookPayload(root, raw, opts)
	}
}

func applyHookPayload(root string, raw []byte, opts *stages.HookOptions) {
	hi, ok := stages.ParseHookInput(raw)
	if !ok {
		opts.PayloadError = "malformed JSON hook payload on stdin"
		return
	}
	absRoot, absErr := filepath.Abs(root)
	if absErr != nil {
		absRoot = filepath.Clean(root)
	}
	hiFiles := hi.EffectiveFiles()
	if opts.TargetFile == "" && len(hiFiles) > 0 {
		opts.TargetFile = hiFiles[0]
	} else if opts.TargetFile != "" && len(hiFiles) > 0 {
		wantClean := normalizeHookRelPath(absRoot, opts.TargetFile)
		if !hookFileListMatches(absRoot, wantClean, hiFiles) {
			opts.PayloadError = fmt.Sprintf("hook --file (%s) disagrees with stdin payload file (%s)", wantClean, normalizeHookRelPath(absRoot, hiFiles[0]))
		}
	}
	if opts.SessionID == "" {
		opts.SessionID = hi.SessionID
	}
	opts.HookEvent = hi.HookEvent
	if opts.PayloadError == "" {
		applyHookMutations(root, hi, hiFiles, opts)
	}
}

func normalizeHookRelPath(absRoot, p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) && absRoot != "" {
		if r, err := filepath.Rel(absRoot, p); err == nil {
			p = r
		}
	}
	return filepath.ToSlash(strings.TrimPrefix(filepath.Clean(p), "./"))
}

func hookFileListMatches(absRoot, wantClean string, hiFiles []string) bool {
	for _, hf := range hiFiles {
		if normalizeHookRelPath(absRoot, hf) == wantClean {
			return true
		}
	}
	return false
}

func applyHookMutations(root string, hi stages.HookInput, hiFiles []string, opts *stages.HookOptions) {
	mutTarget := opts.TargetFile
	if len(hiFiles) > 0 {
		mutTarget = hiFiles[0]
	}
	muts := hi.ResolveHookMutations(root, mutTarget)
	opts.Mutations = muts
	for _, m := range muts {
		if m.Error != "" {
			opts.PayloadError = m.Error
			break
		}
	}
	opts.CompareWriteProposal = opts.CaptureFindings && opts.PayloadError == "" &&
		len(hiFiles) == 1 && len(muts) == 1 && muts[0].Op == stages.MutationUpdate &&
		hi.IsCompleteWriteProposal()
	if len(muts) > 0 {
		if muts[0].TargetFile != "" {
			opts.TargetFile = muts[0].TargetFile
		}
		opts.InlineContent = muts[0].Content
		opts.HasInline = muts[0].HasContent
	}
}

func applyHookTopology(ctx context.Context, o hookCommandOpts, opts stages.HookOptions) error {
	if o.topologyPath == "" {
		return nil
	}
	version, err := fsm.ParseSessionVersion(o.sessionVersion)
	if err != nil {
		return err
	}
	o.findings.topologyState = "unavailable"
	if scope := inTopology(ctx, o.root, o.topologyPath, opts, version); scope != nil {
		o.findings.topologyState = "observed"
		o.findings.topology, o.findings.typeCoverage = scope.Findings, scope.Coverage
	}
	return nil
}

func cmdPost(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("post", flag.ContinueOnError)
	root := fs.String("root", ".", "repository root")
	planID := fs.String("plan", "", "Pre-Flight plan ID (or 'latest' to require latest saved plan)")
	baseRef := fs.String("base", "", "optional git base ref")
	pkgFlag := fs.String("pkg", "", "optional comma-separated Go packages to test even on clean tree")
	auditAll := fs.Bool("audit", false, "run AST audit across all Go files in root even when clean")
	runBench := fs.Bool("bench", false, "also run throttled benchmarks")
	skipExec := fs.Bool("skip-exec", false, "skip build/vet/test execution")
	strict := fs.Bool("strict", false, "enforce strict exit policy (escalate unresolved audit_required to exit 2)")
	failOnNewOnly := fs.Bool("fail-on-new-only", false, "report full baseline inventory when --audit is set, but exit 2 only on net-new/worsened diff findings")
	noState := fs.Bool("no-state", false, "do not persist session dedup state")
	session := fs.String("session", "default", "session ID")
	asJSON := fs.Bool("json", false, "emit JSON output")
	pairFlags := registerPairFlags(fs)
	topology := registerTopologyOutput(fs)
	findings := registerFindingsOutput(fs)
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return code
	}
	planExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "plan" {
			planExplicit = true
		}
	})
	if !findings.prepare(*root, pairFlags.out, pairFlags.peer, topology.path) {
		return 2
	}
	pair := pairFlags.begin(ctx, *root, true, findings.out)
	loads := stages.NewGoLoads(ctx)
	topology.write(ctx, *root, loads, findings, pairFlags.out, pairFlags.peer, findings.out)
	rep, err := stages.RunPostFlight(ctx, *root, stages.PostOptions{
		CaptureFindings: findings.out != "",
		PlanID:          *planID,
		PlanExplicit:    planExplicit,
		GoLoads:         loads,
		BaseRef:         *baseRef,
		SessionID:       *session,
		Packages:        splitCSV(*pkgFlag),
		AuditAll:        *auditAll,
		RunBench:        *runBench,
		SkipExec:        *skipExec,
		ReadOnly:        *noState || *skipExec,
		Strict:          *strict,
		FailOnNewOnly:   *failOnNewOnly,
	}, nil, nil)
	if err != nil {
		return emitCLIError(policy.StagePostFlight, *root, *session, fmt.Sprintf("post-flight failed: %v", err), *asJSON, 2)
	}
	pair.finish(ctx, &rep, nil)
	findings.gate(rep)
	printReport(rep, *asJSON)
	return rep.ExitCode
}

func cmdReview(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	root := fs.String("root", ".", "repository root")
	baseRef := fs.String("base", "", "git base ref to diff against (e.g. origin/main or HEAD~1)")
	pkgCSV := fs.String("pkg", "", "optional comma-separated Go packages to include")
	query := fs.String("query", "", "review question or focus keywords for Qdrant rule retrieval")
	auditAll := fs.Bool("audit", false, "audit all first-party files even when clean")
	deepReview := fs.Bool("deep", false, "audit all lines/functions of changed files and medium-confidence signals in one pass")
	execTests := fs.Bool("exec", false, "also execute throttled build/vet/test checks")
	strict := fs.Bool("strict", false, "enforce strict exit policy")
	failOnNewOnly := fs.Bool("fail-on-new-only", false, "report full baseline inventory when --audit is set, but exit 2 only on net-new/worsened diff findings")
	session := fs.String("session", "review", "session ID for rule deduplication")
	asJSON := fs.Bool("json", false, "emit JSON output")
	topology := registerTopologyOutput(fs)
	findings := registerFindingsOutput(fs)
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return code
	}
	if !findings.prepare(*root, "", "", topology.path) {
		return 2
	}
	loads := stages.NewGoLoads(ctx)
	topology.write(ctx, *root, loads, findings, "", "", findings.out)
	rep, err := stages.RunPostFlight(ctx, *root, stages.PostOptions{
		CaptureFindings: findings.out != "",
		GoLoads:         loads,
		BaseRef:         *baseRef,
		SessionID:       *session,
		Packages:        splitCSV(*pkgCSV),
		AuditAll:        *auditAll,
		DeepReview:      *deepReview,
		SkipExec:        !*execTests,
		SkipPlanCheck:   true,
		Query:           *query,
		ReadOnly:        true,
		Strict:          *strict,
		FailOnNewOnly:   *failOnNewOnly,
	}, nil, nil)
	if err != nil {
		return emitCLIError(policy.StagePostFlight, *root, *session, fmt.Sprintf("review failed: %v", err), *asJSON, 2)
	}
	findings.gate(rep)
	printReport(rep, *asJSON)
	return rep.ExitCode
}

func emitCLIError(stage policy.Stage, root, sessionID, msg string, asJSON bool, code int) int {
	if !asJSON {
		fmt.Fprintln(os.Stderr, msg)
		return code
	}
	rep := stages.GateReport{
		Stage:     stage,
		Status:    stages.StatusBlock,
		ExitCode:  code,
		Root:      root,
		SessionID: sessionID,
		Counts:    stages.IssueCounts{Total: 1, Block: 1},
		Checks:    map[string]stages.CheckStatus{"cli_input": {Status: "error", Detail: msg}},
		Issues: []stages.Issue{{
			RuleID:   policy.RuleParseOrIOError,
			Stage:    stage,
			Severity: policy.SeverityBlock,
			Message:  msg,
		}},
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	printReport(rep, true)
	return code
}
