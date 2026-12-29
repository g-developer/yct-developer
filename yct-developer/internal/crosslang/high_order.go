package crosslang

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

const highOrderCoverageGap = "native-architecture-unavailable"

// HighOrderIssue is the shared, non-binding projection of a concrete detector emission.
type HighOrderIssue struct {
	ID       string `json:"id"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	EndLine  int    `json:"-"`
	Lines    []int  `json:"-"`
	Severity string `json:"severity,omitempty"`
	Detail   string `json:"detail"`
	Action   string `json:"action"`
}

// HighOrderGap records missing analysis, never a proven source defect.
type HighOrderGap struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// ProjectHighOrderIssues selects existing detectors without changing canonical bindings.
func ProjectHighOrderIssues(signals []HighLevelSignal) []HighOrderIssue {
	return projectHighOrderIssues(signals, false, false)
}

// ProjectPostHighOrderIssues projects all In-Flight issues plus Post-Flight/review container/cgroup signals.
func ProjectPostHighOrderIssues(signals []HighLevelSignal) []HighOrderIssue {
	return projectHighOrderIssues(signals, true, false)
}

// ProjectDeepHighOrderIssues projects Post-Flight/review signals including medium-confidence patterns for --deep reviews.
func ProjectDeepHighOrderIssues(signals []HighLevelSignal) []HighOrderIssue {
	return projectHighOrderIssues(signals, true, true)
}

type highOrderAdmitFn func(signal HighLevelSignal, includePostOnly bool) bool

func admitAlways(_ HighLevelSignal, _ bool) bool { return true }
func admitHighConfidence(s HighLevelSignal, _ bool) bool {
	return s.Confidence == "high"
}
func admitHighConfidenceAndCap(s HighLevelSignal, _ bool) bool {
	return s.Confidence == "high" && s.Capability != ""
}

var highOrderAdmitRules = map[string]highOrderAdmitFn{
	SigArchFactoryRegistryGap:       admitAlways,
	SigArchStateMagicInAdapter:      admitAlways,
	SigArchStateTransitionAsymmetry: admitAlways,
	SigArchGodFile:                  admitAlways,
	SigArchGodStruct:                admitAlways,
	SigArchStatefulClosure:          admitAlways,
	SigArchTransportSQL:             admitAlways,
	SigArchBooleanOptions:           admitAlways,
	SigArchNativeCrossLayer:         admitAlways,
	SigArchNativeInterfaceBloat:     admitAlways,
	SigArchPackageFileBloat:         admitAlways,
	SigArchNestedModuleLayout:       admitAlways,
	SigArchMilestoneFileDrift:       admitAlways,
	SigArchCrossLayerCoupling:       admitAlways,
	SigArchInterfaceBloat:           admitAlways,
	SigArchExcessiveFanOut:          admitAlways,
	SigGoRequestFanout:              admitAlways,
	SigGoSpawnRecovery:              admitAlways,
	SigGoRequestContext:             admitAlways,
	SigGoMetricCardinality:          admitAlways,
	SigGoDomainAmbient:              admitAlways,
	SigGoTransactionRetry:           admitAlways,
	SigGoMiddlewareOrder:            admitAlways,
	SigGoLogicClone:                 admitAlways,
	SigSQLMigrationDrop:             admitAlways,
	SigSQLMigrationNotNull:          admitAlways,
	SigSQLMigrationIndex:            admitAlways,
	SigSQLTriggerJSONBWriteAmp:      admitAlways,
	SigAlgoLargeContainerDegrade: func(s HighLevelSignal, _ bool) bool {
		return s.SectionOrSymbol == "sql.deep_offset"
	},
	SigAlgoRepeatedAllocInHotLoop: func(s HighLevelSignal, _ bool) bool {
		return s.Confidence == "high" && s.GoPool != nil
	},
	SigAlgoNestedLookupInLoop: func(s HighLevelSignal, _ bool) bool {
		return s.Confidence == "high" || s.GoHotLoop != nil
	},
	SigNetConnPoolOrKeepAliveMissing: func(s HighLevelSignal, _ bool) bool {
		return s.Confidence == "high" || (s.AdapterKind == "go" && s.Confidence == "medium")
	},
	SigPipeDirtyWriteIsolation: func(s HighLevelSignal, _ bool) bool {
		return s.Confidence == "high" || s.GoPipeline != nil
	},
	SigNetRetryStormOrNoBackoff:        admitHighConfidence,
	SigNetMissingCircuitOrBackpressure: admitHighConfidence,
	SigLinuxUnboundedPipeProcess:       admitHighConfidence,
	SigLinuxUnboundedMemoryOrIO:        admitHighConfidence,
	SigLinuxKernelSysctlRisk:           admitHighConfidence,
	SigPipeIdempotencyKeyOverwrite:     admitHighConfidence,
	SigPipeMultiSourceMetricDrift:      admitHighConfidence,
	SigPipeWatermarkRollback:           admitHighConfidence,
	SigPipeSilentNullFallback:          admitHighConfidence,
	SigPipeLateOutOfOrderData:          admitHighConfidence,
	SigLinuxContainerCgroupOOM: func(s HighLevelSignal, includePostOnly bool) bool {
		return includePostOnly && s.Confidence == "high"
	},
	SigNetLBHealthcheckOrDrainRisk: func(s HighLevelSignal, _ bool) bool {
		return s.Confidence == "high" && (s.Severity == "audit_required" || s.Severity == "block")
	},
	SigNetMissingTimeout: admitHighConfidence,
	SigLinuxFDOrResourceLeak: func(s HighLevelSignal, _ bool) bool {
		return s.Confidence == "high" && (s.AdapterKind != "go" || s.GoResource != nil)
	},
	SigConcLockOrderInversion:    admitHighConfidence,
	SigConcIOUnderLock:           admitHighConfidence,
	SigConcUnboundedQueueOrTasks: admitHighConfidence,
	SigConcTaskLeakOrNoCancel:    admitHighConfidence,
	SigGoMutexCopyOrDeferLeak:    admitHighConfidence,
	phase3PythonAsyncSignal:      admitHighConfidenceAndCap,
	phase3PythonResourceSignal:   admitHighConfidenceAndCap,
	phase3PythonBoundarySignal:   admitHighConfidenceAndCap,
	phase3TypeScriptBoundary:     admitHighConfidenceAndCap,
	phase3TypeScriptEffect:       admitHighConfidenceAndCap,
	phase3TypeScriptUnknown:      admitHighConfidenceAndCap,
	phase3JavaLayeredSignal:      admitHighConfidenceAndCap,
	phase3JavaSpringSignal:       admitHighConfidenceAndCap,
	phase3JavaExceptionSignal:    admitHighConfidenceAndCap,
	phase3DistributedSignal:      admitHighConfidenceAndCap,
	phase3PersistenceSignal:      admitHighConfidenceAndCap,
}

func sortHighOrderIssues(out []HighOrderIssue) {
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Detail != b.Detail {
			return a.Detail < b.Detail
		}
		return a.Action < b.Action
	})
}

func hasRequiredSignalFields(s HighLevelSignal) bool {
	return s.Confidence != "fallback" && s.File != "" && s.LineStart >= 1 && s.Detail != ""
}

func admitMediumConfidenceSignal(signal HighLevelSignal, includePostOnly, includeMedium bool) (HighLevelSignal, bool) {
	if !includeMedium || signal.Confidence != "medium" {
		return signal, false
	}
	if signal.SignalID == SigLinuxContainerCgroupOOM && !includePostOnly {
		return signal, false
	}
	if signal.Severity == "" || signal.Severity == "block" {
		signal.Severity = "advisory"
	}
	return signal, true
}

func admitHighOrderSignal(signal HighLevelSignal, includePostOnly, includeMedium bool) (HighLevelSignal, bool) {
	if !hasRequiredSignalFields(signal) {
		return signal, false
	}
	admitFn, ok := highOrderAdmitRules[signal.SignalID]
	if !ok {
		return signal, false
	}
	if admitFn(signal, includePostOnly) {
		return signal, true
	}
	return admitMediumConfidenceSignal(signal, includePostOnly, includeMedium)
}

func projectHighOrderIssues(signals []HighLevelSignal, includePostOnly, includeMedium bool) []HighOrderIssue {
	out := []HighOrderIssue{}
	type highOrderIssueKey struct {
		ID, File                 string
		Line, EndLine            int
		Severity, Detail, Action string
	}
	seen := make(map[highOrderIssueKey]bool, len(signals))
	for _, raw := range signals {
		signal, ok := admitHighOrderSignal(raw, includePostOnly, includeMedium)
		if !ok {
			continue
		}
		issue := HighOrderIssue{
			ID:       signal.SignalID,
			File:     filepath.ToSlash(signal.File),
			Line:     signal.LineStart,
			EndLine:  signal.LineEnd,
			Lines:    append([]int(nil), signal.Lines...),
			Severity: signal.Severity,
			Detail:   signal.Detail,
			Action:   signal.SuggestedAction,
		}
		key := highOrderIssueKey{issue.ID, issue.File, issue.Line, issue.EndLine, issue.Severity, issue.Detail, issue.Action}
		if !seen[key] {
			seen[key] = true
			out = append(out, issue)
		}
	}
	sortHighOrderIssues(out)
	return out
}

// ObserveHighOrderFile runs the complete existing observation once, including native callbacks.
func ObserveHighOrderFile(ctx context.Context, root, file string, src []byte, indexes ...*TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState, []HighOrderIssue, []HighOrderGap) {
	return observeHighOrderFile(ctx, root, file, src, false, false, indexes...)
}

// ObservePostHighOrderFile runs ObserveHighOrderFile using Post-Flight/review issue projection.
func ObservePostHighOrderFile(ctx context.Context, root, file string, src []byte, indexes ...*TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState, []HighOrderIssue, []HighOrderGap) {
	return observeHighOrderFile(ctx, root, file, src, true, false, indexes...)
}

// ObserveDeepPostHighOrderFile runs Post-Flight/review observation including medium-confidence findings.
func ObserveDeepPostHighOrderFile(ctx context.Context, root, file string, src []byte, indexes ...*TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState, []HighOrderIssue, []HighOrderGap) {
	return observeHighOrderFile(ctx, root, file, src, true, true, indexes...)
}

func observeHighOrderFile(ctx context.Context, root, file string, src []byte, includePostOnly, includeMedium bool, indexes ...*TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState, []HighOrderIssue, []HighOrderGap) {
	var hints []HighLevelSignal
	gaps := []HighOrderGap{}
	if err := ctx.Err(); err != nil {
		return nil, archfacts.ExternalUnavailable, nil, []HighOrderGap{{file, err.Error()}}
	}
	raw, state := ObserveWorkspaceFileWithArchitectureEvidenceContext(ctx, root, file, src, nil, nil, func(hint HighLevelSignal) {
		if hint.SignalID == highOrderCoverageGap {
			gaps = append(gaps, HighOrderGap{hint.File, hint.Detail})
		} else {
			hints = append(hints, hint)
		}
	}, indexes...)
	if state == archfacts.SyntaxInvalid || state == archfacts.Truncated {
		gaps = append(gaps, HighOrderGap{file, "local observation coverage: " + string(state)})
	}
	if err := ctx.Err(); err != nil {
		gaps = append(gaps, HighOrderGap{file, err.Error()})
	}
	combined := append(append([]HighLevelSignal(nil), raw...), hints...)
	return raw, state, projectHighOrderIssues(combined, includePostOnly, includeMedium), gaps
}

// ObserveHighOrderWorkspace shares the exact cross-file passes with deep-audit.
// The caller owns admission; this function never walks the workspace.
func ObserveHighOrderWorkspace(ctx context.Context, root string, files []WorkspaceSourceFile) ([]HighLevelSignal, error) {
	return ObserveHighOrderWorkspaceScoped(ctx, root, files, nil)
}

// ObserveHighOrderWorkspaceScoped runs lock-order analysis only for targetDirs when non-nil,
// avoiding wasted work on unrelated packages during diff Post-Flight checks.
func ObserveHighOrderWorkspaceScoped(ctx context.Context, root string, files []WorkspaceSourceFile, targetDirs map[string]bool) ([]HighLevelSignal, error) {
	signals, gaps, err := scopeFromDirs(targetDirs).ObserveWorkspace(ctx, root, files)
	if err == nil && len(gaps) > 0 {
		err = fmt.Errorf("%s: %s (%d affected packages)", gaps[0].File, gaps[0].Reason, len(gaps))
	}
	return signals, err
}

func (s HighOrderScope) scopedGoGroups(files []WorkspaceSourceFile) (map[string][]GoPackageFile, []string) {
	groups := make(map[string][]GoPackageFile)
	for _, file := range files {
		if file.LangKind == "go" && !strings.HasSuffix(file.RelPath, "_test.go") {
			dir := filepath.ToSlash(filepath.Dir(file.RelPath))
			if s.IncludesPackage(dir) {
				groups[dir] = append(groups[dir], GoPackageFile{RelPath: file.RelPath, Src: file.Content})
			}
		}
	}
	dirs := make([]string, 0, len(groups))
	for dir := range groups {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return groups, dirs
}

func (s HighOrderScope) ObserveWorkspace(ctx context.Context, root string, files []WorkspaceSourceFile) ([]HighLevelSignal, []HighOrderGap, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	groups, dirs := s.scopedGoGroups(files)
	var out []HighLevelSignal
	var gaps []HighOrderGap
	for _, dir := range dirs {
		if err := ctx.Err(); err != nil {
			return out, gaps, err
		}
		if len(groups[dir]) >= 2 {
			signals, state := AnalyzeGoPackageLockOrderWithCoverage(groups[dir])
			out = append(out, signals...)
			if state != archfacts.Complete {
				gaps = append(gaps, HighOrderGap{dir, "package lock-order coverage: " + string(state)})
			}
		}
	}
	out = append(out, ObserveWorkspacePackageGraph(root, files)...)
	out = append(out, ObserveRepoLayoutHygiene(ctx, root, files)...)
	clones, err := AnalyzeGoLogicClones(ctx, files)
	if err != nil {
		return out, gaps, err
	}
	out = append(out, clones...)
	scriptClones, err := AnalyzeMultiLangLogicClones(ctx, files)
	if err != nil {
		return out, gaps, err
	}
	out = append(out, scriptClones...)
	strategyDispatches, err := AnalyzeGoRepeatedSwitchDispatch(ctx, files)
	if err != nil {
		return out, gaps, err
	}
	return append(out, strategyDispatches...), gaps, nil
}

// IsWorkspaceSourcePath is shared with deep-audit discovery, before language admission.
func IsWorkspaceSourcePath(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	switch strings.ToLower(filepath.Ext(base)) {
	case ".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".java", ".sql", ".conf", ".yaml", ".yml":
		return true
	}
	return base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") ||
		strings.Contains(base, "sysctl") || strings.Contains(base, "nginx") || strings.Contains(base, "docker-compose") || base == "compose.yml" || base == "compose.yaml"
}

// CollectHighOrderWorkspace matches deep-audit's default first-party admission and limits.
func CollectHighOrderWorkspace(ctx context.Context, root string, classifier *analyzer.RepoFileClassifier) ([]WorkspaceSourceFile, []HighOrderGap) {
	return CollectHighOrderWorkspaceScoped(ctx, root, classifier, nil)
}

func scopeFromDirs(dirs map[string]bool) HighOrderScope {
	var pkgs []string
	for dir, selected := range dirs {
		if selected {
			pkgs = append(pkgs, dir)
		}
	}
	return NewHighOrderScope(dirs == nil, nil, pkgs)
}

func CollectHighOrderWorkspaceScoped(ctx context.Context, root string, classifier *analyzer.RepoFileClassifier, targetDirs map[string]bool) ([]WorkspaceSourceFile, []HighOrderGap) {
	return scopeFromDirs(targetDirs).CollectWorkspace(ctx, root, classifier)
}

const (
	workspaceFileLimit = 5000
	workspaceByteLimit = 64 << 20
)
