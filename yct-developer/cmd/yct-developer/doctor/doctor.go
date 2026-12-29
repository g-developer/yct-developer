package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/hooks"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/yctca"
)

type cmdOptions struct {
	root           string
	checkSchema    bool
	checkCatalog   bool
	asJSON         bool
	fix            bool
	dryRun         bool
	snapshotSource string
	skillSource    string
}

// Run executes the `yct-developer doctor` subcommand and returns the process exit code.
func Run(ctx context.Context, args []string, version, revision string) int {
	opts, code, ok := parseDoctorFlags(args)
	if !ok {
		return code
	}
	absRoot, err := filepath.Abs(opts.root)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	state := gatherDoctorState(ctx, opts, absRoot, version, revision)
	if !emitDoctorOutput(state.textInput, version) {
		return 2
	}
	if state.failed {
		return 2
	}
	return 0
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

type doctorState struct {
	textInput doctorTextInput
	failed    bool
}

func gatherDoctorState(ctx context.Context, opts cmdOptions, absRoot, version, revision string) doctorState {
	report := map[string]any{"version": version, "revision": revision, "root": absRoot}
	pol, sources, policyCheck, polErr := loadDoctorPolicyReport(absRoot, report)
	matrix := buildDoctorToolMatrix(ctx, absRoot, report)
	coverage, qdrant, qStatus, qHealth := inspectDoctorInfra(ctx, absRoot, pol, polErr, report)
	stable, snapshotCheck := inspectDoctorSnapshot()
	hostReport := hooks.InspectHosts(ctx, absRoot, stable)
	executeCatalog := opts.checkCatalog && !opts.dryRun
	pyCatCheck, hostCatalogs := Catalogs(ctx, opts.skillSource, executeCatalog, hostReport)
	schemaRep, schemaWarnCount := evaluateDoctorSchema(ctx, doctorSchemaEvalInput{
		absRoot: absRoot, opts: opts, pol: pol, polErr: polErr, qHealth: qHealth,
		hostReport: hostReport, report: report, qdrant: qdrant,
	})
	repairFailed := false
	if opts.fix {
		hostReport, pyCatCheck, hostCatalogs, repairFailed = runDoctorRepairPhase(ctx, doctorRepairPhaseInput{
			absRoot: absRoot, stable: stable, opts: opts, matrix: matrix, snapshotCheck: snapshotCheck,
			hostReport: hostReport, pyCatCheck: pyCatCheck, hostCatalogs: hostCatalogs, executeCatalog: executeCatalog, report: report,
		})
	}
	warnings := collectDoctorWarnings(absRoot, coverage, matrix, hostReport, pyCatCheck, schemaRep)
	report["python_catalog"] = pyCatCheck
	if len(warnings) > 0 {
		report["warnings"] = warnings
	}
	report["readiness"] = map[string]any{
		"tools": matrix, "policy": policyCheck, "snapshot": snapshotCheck,
		"python_catalog": pyCatCheck, "python_catalog_by_host": hostCatalogs,
		"hosts": hostReport, "qdrant": qdrant,
	}
	catalogFailed := isDoctorCatalogFailed(opts, executeCatalog, pyCatCheck)
	failed := polErr != nil || schemaWarnCount > 0 || catalogFailed || (opts.fix && !opts.dryRun && repairFailed)
	return doctorState{
		failed: failed,
		textInput: doctorTextInput{
			opts: opts, absRoot: absRoot, polErr: polErr, qStatus: qStatus, sources: sources,
			matrix: matrix, policyCheck: policyCheck, snapshotCheck: snapshotCheck, pyCatCheck: pyCatCheck,
			hostCatalogs: hostCatalogs, hostReport: hostReport, warnings: warnings, report: report,
		},
	}
}

func isDoctorCatalogFailed(opts cmdOptions, executeCatalog bool, pyCat Check) bool {
	if executeCatalog && pyCat.Status != "ready" {
		return true
	}
	return opts.skillSource != "" && pyCat.Status == "blocked"
}

func parseDoctorFlags(args []string) (cmdOptions, int, bool) {
	var o cmdOptions
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.StringVar(&o.root, "root", ".", "repository root")
	fs.BoolVar(&o.checkSchema, "check-qdrant-schema", false, "inspect configured Qdrant schema")
	fs.BoolVar(&o.checkCatalog, "check-python-catalog", false, "run the trusted --skill-source checklist with uv (skipped in dry-run)")
	fs.BoolVar(&o.asJSON, "json", false, "emit JSON output")
	fs.BoolVar(&o.fix, "fix", false, "repair detected tools and project hosts; never grant trust or index")
	fs.BoolVar(&o.dryRun, "dry-run", false, "preview the repair plan without writes (requires --fix)")
	fs.StringVar(&o.snapshotSource, "snapshot-source", "", "checked explicit release snapshot source for a missing or corrupt stable snapshot")
	fs.StringVar(&o.skillSource, "skill-source", "", "local yct-developer skill root for absent project skill links")
	if code, ok := parseSubcommandFlags(fs, args); !ok {
		return o, code, false
	}
	if o.dryRun && !o.fix {
		fmt.Fprintln(os.Stderr, "doctor --dry-run requires --fix")
		return o, 2, false
	}
	return o, 0, true
}

func loadDoctorPolicyReport(absRoot string, report map[string]any) (policy.Policy, []string, Check, error) {
	pol, sources, polErr := policy.LoadEffective(absRoot)
	if sources == nil {
		sources = []string{}
	}
	report["policy_ok"] = polErr == nil
	report["policy_sources"] = sources
	policyCheck := Check{Status: "ready", Path: policy.ProjectPolicyPath(absRoot)}
	if _, err := os.Stat(policyCheck.Path); os.IsNotExist(err) {
		policyCheck.Status = "defaults"
		policyCheck.Detail = "project .yct-dev/policy.yaml absent; effective defaults and available overlays are valid"
	} else if err != nil {
		policyCheck.Status = "unreadable"
		policyCheck.Detail = err.Error()
	}
	if polErr != nil {
		report["policy_error"] = polErr.Error()
		policyCheck.Status = "invalid"
		policyCheck.Detail = polErr.Error()
	} else {
		report["policy_mode"] = pol.Mode
		report["top_k"] = fmt.Sprintf("%d/%d", pol.Retrieval.TopK, pol.Retrieval.MaxTopK)
	}
	return pol, sources, policyCheck, polErr
}

func buildDoctorToolMatrix(ctx context.Context, absRoot string, report map[string]any) map[string]Check {
	matrix := doctorMatrix(ctx, absRoot)
	tools := make(map[string]string, len(matrix))
	for name, check := range matrix {
		if check.Path != "" {
			tools[name] = check.Path
		} else {
			tools[name] = "MISSING"
		}
	}
	report["tools"] = tools
	return matrix
}

func inspectDoctorInfra(ctx context.Context, absRoot string, pol policy.Policy, polErr error, report map[string]any) (*yctca.CoverageSummary, map[string]string, string, string) {
	hasIndex := false
	for _, dir := range []string{".codegraph", ".serena"} {
		if info, err := os.Stat(filepath.Join(absRoot, dir)); err == nil && info.IsDir() {
			hasIndex = true
		}
	}
	var coverage *yctca.CoverageSummary
	if hasIndex {
		result := yctca.NewClient().Coverage(ctx, absRoot)
		coverage = &result
		report["index_coverage"] = result
	} else {
		report["index_coverage"] = doctorNoIndex
	}
	qStatus, qHealth := "offline", "offline"
	if polErr == nil && pol.Retrieval.QdrantURL != "" {
		base := strings.TrimRight(pol.Retrieval.QdrantURL, "/")
		qHealth = doctorService(ctx, base+"/healthz")
		qStatus = doctorService(ctx, base+"/collections/"+pol.Retrieval.Collection)
	}
	qdrant := map[string]string{"url": pol.Retrieval.QdrantURL, "collection": pol.Retrieval.Collection, "status": qStatus, "health": qHealth}
	report["qdrant"] = qdrant
	return coverage, qdrant, qStatus, qHealth
}

func inspectDoctorSnapshot() (string, Check) {
	home, homeErr := os.UserHomeDir()
	if homeErr != nil || !filepath.IsAbs(home) {
		return "", Check{Status: "blocked", Detail: "home directory unavailable"}
	}
	stable := StablePath(home)
	return stable, doctorSnapshot(stable)
}

type doctorSchemaEvalInput struct {
	absRoot    string
	opts       cmdOptions
	pol        policy.Policy
	polErr     error
	qHealth    string
	hostReport map[string]hooks.HostReadiness
	report     map[string]any
	qdrant     map[string]string
}

func evaluateDoctorSchema(ctx context.Context, in doctorSchemaEvalInput) (*retrieval.SchemaCheckReport, int) {
	catalogRoot := resolveDoctorCatalogRoot(in.absRoot, in.opts.skillSource, in.hostReport)
	if (!in.opts.checkSchema && (in.qHealth != "http-200" || catalogRoot == "")) || in.polErr != nil {
		return nil, 0
	}
	rep := InspectAndCheckParity(ctx, in.pol, catalogRoot)
	warnCount := 0
	if in.opts.checkSchema {
		in.report["qdrant_schema"] = rep
		warnCount = len(rep.Warnings)
		if rep.Status == "offline" {
			warnCount++
		}
	}
	if rep.Stale {
		in.qdrant["stale"] = "true"
		in.qdrant["stale_reason"] = rep.StaleReason
	} else if rep.MetaStatus == "ok" && rep.RuleCount > 0 {
		in.qdrant["stale"] = "false"
	}
	return &rep, warnCount
}

type doctorRepairPhaseInput struct {
	absRoot        string
	stable         string
	opts           cmdOptions
	matrix         map[string]Check
	snapshotCheck  Check
	hostReport     map[string]hooks.HostReadiness
	pyCatCheck     Check
	hostCatalogs   map[string]Check
	executeCatalog bool
	report         map[string]any
}

func runDoctorRepairPhase(ctx context.Context, in doctorRepairPhaseInput) (map[string]hooks.HostReadiness, Check, map[string]Check, bool) {
	in.report["readiness_phase"] = "before_repair; per-action results include apply and consumer readback"
	plan := doctorRepairPlan(ctx, doctorRepairPlanInput{
		root:           in.absRoot,
		stable:         in.stable,
		source:         in.opts.snapshotSource,
		skillSource:    in.opts.skillSource,
		matrix:         in.matrix,
		snapshot:       in.snapshotCheck,
		hosts:          in.hostReport,
		catalog:        in.pyCatCheck,
		previewCatalog: in.opts.checkCatalog && in.opts.dryRun,
	})
	repairFailed := applyDoctorPlan(ctx, in.absRoot, in.stable, plan, in.opts.dryRun)
	in.report["repair_plan"] = plan
	in.report["dry_run"] = in.opts.dryRun
	if in.opts.dryRun {
		return in.hostReport, in.pyCatCheck, in.hostCatalogs, repairFailed
	}
	in.report["readiness_phase"] = "hosts and catalog after repair; tools and snapshot before repair with per-action readback"
	pyCat := in.pyCatCheck
	if in.executeCatalog && pyCat.Status == "ready" {
		// 只复验已同意的真实目录，避免重新跟随被替换的来源链接。
		pyCat = PythonCatalog(ctx, in.opts.skillSource, pyCat.Path)
	}
	hostReport := hooks.InspectHosts(ctx, in.absRoot, in.stable)
	var hostCatalogs map[string]Check
	if in.executeCatalog {
		_, hostCatalogs = bindDoctorCatalogs(pyCat, hostReport)
	} else {
		pyCat, hostCatalogs = Catalogs(ctx, in.opts.skillSource, false, hostReport)
	}
	if reconcileSkillReadback(in.absRoot, plan, hostCatalogs) {
		repairFailed = true
		hostReport = hooks.InspectHosts(ctx, in.absRoot, in.stable)
		_, hostCatalogs = bindDoctorCatalogs(pyCat, hostReport)
	}
	return hostReport, pyCat, hostCatalogs, repairFailed
}

func reconcileSkillReadback(absRoot string, plan []Action, hostCatalogs map[string]Check) bool {
	failed := false
	for i := range plan {
		a := &plan[i]
		if a.Kind == "skill" && a.Status == "repaired" && hostCatalogs[a.Host].Status != "ready" {
			a.failSkillReadback(absRoot, "host catalog readback failed: "+hostCatalogs[a.Host].Detail)
			failed = true
		}
	}
	return failed
}

func collectDoctorWarnings(absRoot string, coverage *yctca.CoverageSummary, matrix map[string]Check, hostReport map[string]hooks.HostReadiness, pyCat Check, schemaRep *retrieval.SchemaCheckReport) []string {
	warnings := doctorWarnings(absRoot, coverage, matrix, hostReport, pyCat)
	if schemaRep != nil && schemaRep.Stale {
		warnings = append(warnings, "qdrant index stale: "+schemaRep.StaleReason+"; sync or rebuild Qdrant index")
	}
	return warnings
}

type doctorTextInput struct {
	opts          cmdOptions
	absRoot       string
	polErr        error
	qStatus       string
	sources       []string
	matrix        map[string]Check
	policyCheck   Check
	snapshotCheck Check
	pyCatCheck    Check
	hostCatalogs  map[string]Check
	hostReport    map[string]hooks.HostReadiness
	warnings      []string
	report        map[string]any
}

func emitDoctorOutput(in doctorTextInput, version string) bool {
	if in.opts.asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(in.report); err != nil {
			fmt.Fprintf(os.Stderr, "encode doctor json: %v\n", err)
			return false
		}
		return true
	}
	fmt.Printf("[doctor] yct-developer=%s root=%s policy_ok=%v qdrant=%s\n", version, in.absRoot, in.polErr == nil, in.qStatus)
	for _, name := range []string{"go", "git", "python3", "node", "java", "javac", "staticcheck", "golangci-lint", "ruff", "hadolint", "yct-ca", "codegraph"} {
		c := in.matrix[name]
		fmt.Printf("  %s: %s %s %s %s\n", name, c.Status, c.Path, c.Version, c.Detail)
	}
	fmt.Printf("  policy sources: %v\n  policy: %+v\n  snapshot: %+v\n  python_catalog: %+v\n  index coverage: %v\n",
		in.sources, in.policyCheck, in.snapshotCheck, in.pyCatCheck, in.report["index_coverage"])
	printDoctorHostDetails(in.hostReport, in.hostCatalogs)
	for _, w := range in.warnings {
		fmt.Printf("  warn: %s\n", w)
	}
	if in.opts.fix {
		if plan, ok := in.report["repair_plan"].([]Action); ok {
			for _, a := range plan {
				fmt.Printf("  repair %s %s: %s argv=%q %s\n", a.Kind, a.Target, a.Status, a.Argv, a.Detail)
			}
		}
	}
	if in.opts.checkSchema {
		fmt.Printf("  qdrant schema: %+v\n", in.report["qdrant_schema"])
	}
	return true
}

func printDoctorHostDetails(hostReport map[string]hooks.HostReadiness, hostCatalogs map[string]Check) {
	for _, name := range []string{"codex", "claude", "agy", "trae", "trae-cn", "git"} {
		h := hostReport[name]
		fmt.Printf("  host %s: %s enforcement=%s trust=%s skill=%s %s\n", name, h.Status, h.Enforcement, h.Trust, h.SkillStatus, h.Detail)
		if catalog, ok := hostCatalogs[name]; ok {
			fmt.Printf("    python_catalog=%s %s %s\n", catalog.Status, catalog.Path, catalog.Detail)
		}
		if h.StopMode != "" {
			fmt.Printf("    Stop configuration: policy=%s YCT_STOP_MODE=%q effective=%s (hook loading and trust reported separately)\n", h.PolicyStopMode, h.StopModeOverride, h.StopMode)
		}
	}
}
