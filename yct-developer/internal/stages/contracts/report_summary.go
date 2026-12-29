package contracts

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// RootCauseSummary aggregates findings by root-cause category sorted by severity and count.
type RootCauseSummary struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Count    int      `json:"count"`
	Blocking int      `json:"blocking,omitempty"`
	Audit    int      `json:"audit_required,omitempty"`
	Advisory int      `json:"advisory,omitempty"`
	Files    []string `json:"files,omitempty"`
	Rules    []string `json:"rules,omitempty"`
}

// PackageHealthDelta summarizes per-package finding counts and net delta against baseline.
type PackageHealthDelta struct {
	Package            string `json:"package"`
	Total              int    `json:"total"`
	DiffOrNew          int    `json:"diff_or_new"`
	BaselineOrWaived   int    `json:"baseline_or_waived"`
	Block              int    `json:"block,omitempty"`
	AuditRequired      int    `json:"audit_required,omitempty"`
	Advisory           int    `json:"advisory,omitempty"`
	ComplexityWorsened int    `json:"complexity_worsened,omitempty"`
	ComplexityExisting int    `json:"complexity_existing,omitempty"`
	NetDelta           int    `json:"net_delta"`
}

type rootCauseRuleSpec struct {
	Key   string
	Label string
}

var rootCauseRuleSpecs = map[string]rootCauseRuleSpec{
	policy.RuleFunctionComplexityWarn:         {"function_complexity", "Overlong, deeply nested, or high-cyclomatic functions"},
	policy.RuleIgnoredErrorRisk:               {"ignored_error", "Returned errors discarded or unchecked"},
	policy.RuleUncheckedTypeAssertion:         {"unchecked_type_assertion", "Unchecked type assertions"},
	policy.RuleIOInsideLock:                   {"concurrency_io_under_lock", "Blocking I/O or heavy work inside lock critical sections"},
	policy.RuleGoMutexCopy:                    {"concurrency_mutex_copy", "Mutex passed or copied by value"},
	policy.RuleLockWithoutDeferUnlock:         {"concurrency_lock_hygiene", "Lock acquired without guaranteed unlock"},
	policy.RuleGoroutineLifecycleLeak:         {"concurrency_lifecycle", "Goroutine missing cancellation or join ownership"},
	policy.RuleHandlerCtxDetached:             {"request_context_ownership", "Request handler detaches caller context"},
	policy.RuleHTTPNoTimeout:                  {"network_timeout", "Outbound HTTP client missing timeout"},
	policy.RuleHTTPServerNoTimeouts:           {"network_timeout", "HTTP server missing read/write/idle timeouts"},
	policy.RuleSQLQueryInLoop:                 {"n_plus_one_query", "SQL or remote query executed inside loop"},
	policy.RuleUnboundedSelect:                {"unbounded_query", "Unbounded SQL query without WHERE/LIMIT"},
	policy.RuleUnboundedReadAll:               {"unbounded_payload", "Unbounded payload read into memory"},
	policy.RuleDeferInLoopLeak:                {"defer_in_loop", "Deferred cleanup inside loop"},
	policy.RuleSQLTxMissingRollback:           {"tx_boundary", "SQL transaction missing rollback guard"},
	policy.RuleSQLSchemaDrift:                 {"sql_schema_drift", "SQL migration or query references undeclared schema symbol"},
	policy.RuleSQLRepeatableReadStaleLock:     {"tx_isolation_stale_lock", "Repeatable-read snapshot combined with FOR SHARE or unlocked sibling read"},
	policy.RuleDecimalSQLDoubleRounding:       {"decimal_double_rounding", "Nested SQL division/multiplication inside ROUND paired with exact equality"},
	policy.RuleResourceLeakAndErr:             {"resource_leak", "Opened handle missing close or error check"},
	policy.RuleTimerLeakInLoop:                {"timer_leak", "Ticker or timer allocated in loop without stop"},
	policy.RuleDependencyLayerRisk:            {"layer_boundary", "Concrete dependency crosses layer boundary"},
	policy.RuleOutboxTopicWiring:              {"outbox_wiring", "Outbox topic producer lacks consumer/relay"},
	policy.RuleExportSignatureBreak:           {"wire_or_api_compat", "Exported API or wire contract break"},
	policy.RuleLargeInterfaceISP:              {"interface_bloat", "Interface violates ISP role size"},
	policy.RuleGodStructSRP:                   {"struct_cohesion", "Type mixes too many fields or responsibilities"},
	policy.RuleStrategyBranchSmell:            {"branch_dispatch_policy", "Repeated or large branch chain lacks strategy table"},
	policy.RuleExcessiveParamsOptions:         {"parameter_count", "Function exceeds parameter budget"},
	policy.RuleMutableGlobalState:             {"mutable_global_state", "Package-level mutable state"},
	policy.RuleSingletonAntiPattern:           {"singleton_antipattern", "Global singleton outside sync.Once"},
	policy.RuleUnwrappedContextTODO:           {"context_todo", "Production path uses context.TODO()"},
	policy.RulePlanVsCodeDrift:                {"plan_vs_code_drift", "Implementation drifted from Pre-Flight plan"},
	policy.RuleMissingTestsForChange:          {"missing_tests", "Changed production package lacks unit tests"},
	crosslang.SigArchGodFile:                  {"oversized_module", "File combines too many responsibilities"},
	crosslang.SigArchPackageFileBloat:         {"package_file_bloat", "Go package directory contains too many non-test source files"},
	crosslang.SigArchNestedModuleLayout:       {"nested_module_layout", "Nested duplicate go.mod module directory detected"},
	crosslang.SigArchMilestoneFileDrift:       {"milestone_file_drift", "Filename uses milestone/phase prefix instead of capability name"},
	crosslang.SigArchExcessiveFanOut:          {"import_fan_out", "File or package exceeds import fan-out budget"},
	crosslang.SigArchHighCyclomaticComplexity: {"function_complexity", "High cyclomatic complexity"},
	crosslang.SigArchOverlongFunction:         {"function_complexity", "Overlong function"},
	crosslang.SigArchLargeBranchChain:         {"branch_dispatch_policy", "Large conditional branch chain"},
	crosslang.SigAlgoNestedLookupInLoop:       {"nested_lookup_in_loop", "Repeated linear lookup inside loop"},
	crosslang.SigAlgoRepeatedAllocInHotLoop:   {"hot_loop_alloc", "Repeated allocation or encoder in loop"},
	crosslang.SigAlgoLargeContainerDegrade:    {"container_degradation", "Repeated slice/container element shift"},
}

// RootCauseForRule returns a canonical (key, label) pair for a rule or signal ID.
func RootCauseForRule(id string) (string, string) {
	if spec, ok := rootCauseRuleSpecs[id]; ok {
		return spec.Key, spec.Label
	}
	if strings.HasPrefix(id, "arch_") {
		return "architecture_signal", "Architecture or boundary finding"
	}
	if strings.HasPrefix(id, "conc_") || strings.HasPrefix(id, "go_conc") {
		return "concurrency_lifecycle", "Concurrency ownership or lock hygiene"
	}
	if strings.HasPrefix(id, "net_") {
		return "network_resilience", "Network timeout, pool, or retry resilience"
	}
	if strings.HasPrefix(id, "algo_") {
		return "algorithm_efficiency", "Algorithmic or allocation hotspot"
	}
	if id == "" {
		return "unclassified", "Unclassified finding"
	}
	return id, id
}

// PackageDirForFile normalizes a repository-relative file path to its package directory.
func PackageDirForFile(file string) string {
	norm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(file)), "./")
	if norm == "" {
		return "."
	}
	dir := filepath.ToSlash(filepath.Dir(norm))
	if dir == "" {
		return "."
	}
	return dir
}

const defaultTopRootCauseLimit = 10

type rootCauseBucket struct {
	summary RootCauseSummary
	files   map[string]bool
	rules   map[string]bool
}

func updatePackageHealthDelta(pkgs map[string]*PackageHealthDelta, iss Issue) {
	pkg := PackageDirForFile(iss.File)
	ph, ok := pkgs[pkg]
	if !ok {
		ph = &PackageHealthDelta{Package: pkg}
		pkgs[pkg] = ph
	}
	ph.Total++
	if iss.Waived || iss.Scope == "baseline" {
		ph.BaselineOrWaived++
	} else {
		ph.DiffOrNew++
		ph.NetDelta++
	}
	if iss.ComplexityComparison != nil {
		if iss.ComplexityComparison.Attribution == analyzer.ComplexityNewOrWorsened {
			ph.ComplexityWorsened++
		} else if iss.ComplexityComparison.Attribution == analyzer.ComplexityExisting {
			ph.ComplexityExisting++
		}
	}
	if iss.Waived {
		return
	}
	switch iss.Severity {
	case policy.SeverityBlock:
		ph.Block++
	case policy.SeverityAuditRequired:
		ph.AuditRequired++
	default:
		ph.Advisory++
	}
}

func updateRootCauseBucket(roots map[string]*rootCauseBucket, iss Issue) {
	if iss.Waived {
		return
	}
	key, label := RootCauseForRule(iss.RuleID)
	rb, ok := roots[key]
	if !ok {
		rb = &rootCauseBucket{
			summary: RootCauseSummary{Key: key, Label: label},
			files:   make(map[string]bool),
			rules:   make(map[string]bool),
		}
		roots[key] = rb
	}
	rb.summary.Count++
	switch iss.Severity {
	case policy.SeverityBlock:
		rb.summary.Blocking++
	case policy.SeverityAuditRequired:
		rb.summary.Audit++
	default:
		rb.summary.Advisory++
	}
	if iss.File != "" {
		rb.files[iss.File] = true
	}
	if iss.RuleID != "" {
		rb.rules[iss.RuleID] = true
	}
}

func buildSortedRootCauses(roots map[string]*rootCauseBucket) []RootCauseSummary {
	topRoots := make([]RootCauseSummary, 0, len(roots))
	for _, rb := range roots {
		rb.summary.Files = sortedMapKeys(rb.files, 8)
		rb.summary.Rules = sortedMapKeys(rb.rules, 8)
		topRoots = append(topRoots, rb.summary)
	}
	sort.Slice(topRoots, func(i, j int) bool {
		if topRoots[i].Blocking != topRoots[j].Blocking {
			return topRoots[i].Blocking > topRoots[j].Blocking
		}
		if topRoots[i].Audit != topRoots[j].Audit {
			return topRoots[i].Audit > topRoots[j].Audit
		}
		if topRoots[i].Count != topRoots[j].Count {
			return topRoots[i].Count > topRoots[j].Count
		}
		return topRoots[i].Key < topRoots[j].Key
	})
	if len(topRoots) > defaultTopRootCauseLimit {
		topRoots = topRoots[:defaultTopRootCauseLimit]
	}
	return topRoots
}

func buildSortedPackageHealth(pkgs map[string]*PackageHealthDelta) []PackageHealthDelta {
	pkgList := make([]PackageHealthDelta, 0, len(pkgs))
	for _, ph := range pkgs {
		pkgList = append(pkgList, *ph)
	}
	sort.Slice(pkgList, func(i, j int) bool {
		if pkgList[i].NetDelta != pkgList[j].NetDelta {
			return pkgList[i].NetDelta > pkgList[j].NetDelta
		}
		if pkgList[i].Block != pkgList[j].Block {
			return pkgList[i].Block > pkgList[j].Block
		}
		if pkgList[i].AuditRequired != pkgList[j].AuditRequired {
			return pkgList[i].AuditRequired > pkgList[j].AuditRequired
		}
		return pkgList[i].Package < pkgList[j].Package
	})
	return pkgList
}

func summarizeGateIssues(issues []Issue) ([]RootCauseSummary, []PackageHealthDelta) {
	if len(issues) == 0 {
		return nil, nil
	}
	roots := make(map[string]*rootCauseBucket)
	pkgs := make(map[string]*PackageHealthDelta)
	for _, iss := range issues {
		updatePackageHealthDelta(pkgs, iss)
		updateRootCauseBucket(roots, iss)
	}
	return buildSortedRootCauses(roots), buildSortedPackageHealth(pkgs)
}

func sortedMapKeys(m map[string]bool, limit int) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
