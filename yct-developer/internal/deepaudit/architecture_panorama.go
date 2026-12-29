package deepaudit

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
)

type ArchitectureModuleHotspot struct {
	Module         string         `json:"module"`
	Submodule      string         `json:"submodule"`
	FindingCount   int            `json:"finding_count"`
	SeverityCounts map[string]int `json:"severity_counts"`
	PatternCounts  map[string]int `json:"pattern_counts"`
	RootCauses     []string       `json:"root_causes"`
}

type ArchitecturePatternRow struct {
	Key       string   `json:"key"`
	Label     string   `json:"label"`
	Count     int      `json:"count"`
	Modules   []string `json:"modules"`
	Files     []string `json:"files"`
	SignalIDs []string `json:"signal_ids"`
}

type ArchitectureRootCause struct {
	Key       string   `json:"key"`
	Label     string   `json:"label"`
	Count     int      `json:"count"`
	Modules   []string `json:"modules"`
	Files     []string `json:"files"`
	SignalIDs []string `json:"signal_ids"`
}

type ArchitecturePanorama struct {
	ModuleHotspots []ArchitectureModuleHotspot `json:"module_hotspots"`
	Patterns       []ArchitecturePatternRow    `json:"patterns"`
	RootCauses     []ArchitectureRootCause     `json:"root_causes"`
}

type panoramaPatternDef struct {
	key   string
	label string
}

var panoramaPatterns = []panoramaPatternDef{
	{"creational.factory", "Factory"},
	{"creational.registry_singleton", "Registry / Singleton"},
	{"structural.facade", "Facade"},
	{"structural.anti_corruption_layer", "Anti-Corruption Layer"},
	{"structural.isp", "Interface Segregation"},
	{"structural.dip", "Dependency Inversion"},
	{"behavioral.strategy", "Strategy"},
	{"behavioral.state_machine", "State Machine"},
	{"behavioral.event_driven", "Event Driven"},
	{"resilience.concurrency", "Concurrency Resilience"},
	{"resilience.storage", "Storage Resilience"},
	{"resilience.network", "Network Resilience"},
	{"observability.cardinality", "Metric Cardinality"},
	{"maintainability.logic_clones", "Shared Logic Candidates"},
	{"maintainability.package_layout", "Package & Module Layout"},
}

// patternsForSignal is a static SignalID-to-pattern mapping. A signal may
// contribute to multiple rows; human-readable Detail is never parsed here.
var patternIDsBySignal = map[string][]string{
	crosslang.SigGoRequestFanout:                   {"resilience.concurrency"},
	crosslang.SigGoSpawnRecovery:                   {"resilience.concurrency"},
	crosslang.SigGoRequestContext:                  {"resilience.network", "resilience.concurrency"},
	crosslang.SigGoMetricCardinality:               {"observability.cardinality"},
	crosslang.SigGoDomainAmbient:                   {"structural.dip"},
	crosslang.SigGoTransactionRetry:                {"resilience.storage"},
	crosslang.SigGoMiddlewareOrder:                 {"structural.facade", "resilience.network"},
	crosslang.SigGoLogicClone:                      {"maintainability.logic_clones"},
	crosslang.SigSQLMigrationDrop:                  {"resilience.storage"},
	crosslang.SigSQLMigrationNotNull:               {"resilience.storage"},
	crosslang.SigSQLMigrationIndex:                 {"resilience.storage"},
	crosslang.SigSQLTriggerJSONBWriteAmp:           {"resilience.storage"},
	crosslang.SigArchFactoryRegistryGap:            {"creational.factory", "creational.registry_singleton", "behavioral.strategy"},
	crosslang.SigArchBooleanOptions:                {"behavioral.strategy"},
	crosslang.SigArchTransportSQL:                  {"structural.dip", "structural.facade"},
	crosslang.SigArchStateMagicInAdapter:           {"structural.anti_corruption_layer", "behavioral.state_machine"},
	crosslang.SigArchStateTransitionAsymmetry:      {"behavioral.state_machine", "behavioral.event_driven"},
	crosslang.SigArchLargeBranchChain:              {"behavioral.strategy"},
	crosslang.SigArchInterfaceBloat:                {"structural.isp"},
	crosslang.SigArchNativeInterfaceBloat:          {"structural.isp"},
	crosslang.SigArchNativeCrossLayer:              {"structural.facade", "structural.anti_corruption_layer", "structural.dip"},
	crosslang.SigArchCrossLayerCoupling:            {"structural.facade", "structural.anti_corruption_layer", "structural.dip"},
	crosslang.SigArchPackageFileBloat:              {"maintainability.package_layout", "structural.facade"},
	crosslang.SigArchNestedModuleLayout:            {"maintainability.package_layout", "structural.dip"},
	crosslang.SigArchMilestoneFileDrift:            {"maintainability.package_layout"},
	crosslang.SigConcLockOrderInversion:            {"resilience.concurrency"},
	crosslang.SigConcIOUnderLock:                   {"resilience.concurrency"},
	crosslang.SigConcUnboundedQueueOrTasks:         {"resilience.concurrency"},
	crosslang.SigConcTaskLeakOrNoCancel:            {"resilience.concurrency"},
	crosslang.SigGoMutexCopyOrDeferLeak:            {"resilience.concurrency"},
	crosslang.SigLinuxUnboundedPipeProcess:         {"resilience.concurrency"},
	crosslang.SigLinuxFDOrResourceLeak:             {"resilience.storage"},
	crosslang.SigLinuxUnboundedMemoryOrIO:          {"resilience.storage"},
	crosslang.SigLinuxContainerCgroupOOM:           {"resilience.storage"},
	crosslang.SigPipeDirtyWriteIsolation:           {"resilience.storage"},
	crosslang.SigPipeIdempotencyKeyOverwrite:       {"resilience.storage"},
	crosslang.SigPipeMultiSourceMetricDrift:        {"resilience.storage"},
	crosslang.SigPipeWatermarkRollback:             {"resilience.storage"},
	crosslang.SigPipeLateOutOfOrderData:            {"resilience.storage"},
	crosslang.SigNetMissingTimeout:                 {"resilience.network"},
	crosslang.SigNetRetryStormOrNoBackoff:          {"resilience.network"},
	crosslang.SigNetMissingCircuitOrBackpressure:   {"resilience.network"},
	crosslang.SigNetConnPoolOrKeepAliveMissing:     {"resilience.network"},
	crosslang.SigNetLBHealthcheckOrDrainRisk:       {"resilience.network"},
	crosslang.SigPipeSilentNullFallback:            {"resilience.storage", "behavioral.event_driven"},
	"arch_non_atomic_outbox_publish":               {"behavioral.event_driven"},
	"distributed-consumer-idempotency-scope-gap":   {"behavioral.event_driven"},
	"distributed-compensation-partial-failure-gap": {"behavioral.event_driven"},
	"persistence-local-crash-consistency-gap":      {"resilience.storage"},
}

type panoramaSignalMeta struct {
	patterns       []string
	rootCause      architectureRootCauseSpec
	legacyOverride string
	dedupNonGo     bool
	isCanonical    bool
}

func resolveSignalDeepOffset(s crosslang.HighLevelSignal) (panoramaSignalMeta, bool) {
	if s.SignalID == crosslang.SigAlgoLargeContainerDegrade && s.SectionOrSymbol == "sql.deep_offset" {
		return panoramaSignalMeta{
			patterns:  []string{"resilience.storage"},
			rootCause: architectureRootCauseSpec{"deep_offset_pagination", "Explicit deep OFFSET needs query-plan and volume review"},
		}, true
	}
	return panoramaSignalMeta{}, false
}

func patternsForSignal(s crosslang.HighLevelSignal) []string {
	if meta, ok := resolveSignalDeepOffset(s); ok {
		return meta.patterns
	}
	return patternIDsBySignal[s.SignalID]
}

type architectureRootCauseSpec struct {
	key   string
	label string
}

var rootCauseBySignal = map[string]architectureRootCauseSpec{
	crosslang.SigArchGodFile:                       {"oversized_module", "File combines too many responsibilities"},
	crosslang.SigArchPackageFileBloat:              {"package_file_bloat", "Go package directory contains too many non-test source files"},
	crosslang.SigArchNestedModuleLayout:            {"nested_module_layout", "Nested duplicate go.mod module directory detected"},
	crosslang.SigArchMilestoneFileDrift:            {"milestone_file_drift", "Filename uses milestone/phase prefix instead of capability name"},
	crosslang.SigArchStatefulClosure:               {"shared_ui_lifecycle", "Async operations share a large closure"},
	crosslang.SigArchTransportSQL:                  {"transport_sql", "Transport owns data access despite a sibling layer"},
	crosslang.SigArchBooleanOptions:                {"boolean_routing", "Boolean combinations control execution modes"},
	crosslang.SigArchGodStruct:                     {"struct_cohesion", "Behavioral type exceeds the field budget"},
	crosslang.SigArchExcessiveParams:               {"parameter_count", "Function exceeds the parameter budget"},
	crosslang.SigGoRequestFanout:                   {"concurrency_admission", "Repeated work lacks associated bounded admission"},
	crosslang.SigGoSpawnRecovery:                   {"goroutine_panic_boundary", "Caller recovery does not cover a child goroutine"},
	crosslang.SigGoRequestContext:                  {"request_context_ownership", "Caller or request work uses a detached context"},
	crosslang.SigGoMetricCardinality:               {"metric_cardinality", "Metric label dimensions need a cardinality budget"},
	crosslang.SigGoDomainAmbient:                   {"domain_ambient_dependency", "Domain logic reads process ambient state"},
	crosslang.SigGoTransactionRetry:                {"transaction_retry_boundary", "Retry lifetime is inside the transaction"},
	crosslang.SigGoMiddlewareOrder:                 {"middleware_execution_order", "Visible middleware order needs a boundary review"},
	crosslang.SigGoLogicClone:                      {"repeated_logic_candidate", "Large normalized logic repeats across files"},
	crosslang.SigSQLMigrationDrop:                  {"migration_compatibility", "Column removal needs deployed-consumer compatibility review"},
	crosslang.SigSQLMigrationNotNull:               {"migration_existing_rows", "New required column needs an existing-row strategy"},
	crosslang.SigSQLMigrationIndex:                 {"migration_lock_budget", "Index migration needs database and volume confirmation"},
	crosslang.SigSQLTriggerJSONBWriteAmp:           {"trigger_jsonb_write_amplification", "Row-level trigger rewrites JSONB snapshot per row"},
	crosslang.SigArchFactoryRegistryGap:            {"repeated_route_dispatch", "Repeated route dispatch lacks a registry boundary"},
	crosslang.SigArchStateMagicInAdapter:           {"raw_adapter_state", "Adapter embeds raw state literals"},
	crosslang.SigArchStateTransitionAsymmetry:      {"asymmetric_state_transition", "Retry and replay transitions are asymmetric"},
	crosslang.SigArchLargeBranchChain:              {"branch_dispatch_policy", "Branch chain duplicates dispatch policy"},
	crosslang.SigArchInterfaceBloat:                {"interface_role_bloat", "One interface owns too many consumer roles"},
	crosslang.SigArchNativeInterfaceBloat:          {"interface_role_bloat", "One interface owns too many consumer roles"},
	crosslang.SigArchNativeCrossLayer:              {"layer_boundary_dependency", "Concrete dependency crosses a layer boundary"},
	crosslang.SigArchCrossLayerCoupling:            {"layer_boundary_dependency", "Concrete dependency crosses a layer boundary"},
	"arch_non_atomic_outbox_publish":               {"event_delivery_contract", "Event delivery lacks a complete contract"},
	"distributed-consumer-idempotency-scope-gap":   {"event_delivery_contract", "Event delivery lacks a complete contract"},
	"distributed-compensation-partial-failure-gap": {"event_delivery_contract", "Event delivery lacks a complete contract"},
}

func rootCauseForSignal(s crosslang.HighLevelSignal) (string, string) {
	if meta, ok := resolveSignalDeepOffset(s); ok {
		return meta.rootCause.key, meta.rootCause.label
	}
	if spec, ok := rootCauseBySignal[s.SignalID]; ok {
		return spec.key, spec.label
	}
	if strings.HasPrefix(s.SignalID, "conc_") || strings.HasPrefix(s.SignalID, "go_mutex_") {
		return "concurrency_lifecycle", "Concurrency ownership or lifecycle is incomplete"
	}
	if strings.HasPrefix(s.SignalID, "net_") {
		return "network_resilience", "Network resilience boundary is incomplete"
	}
	if strings.HasPrefix(s.SignalID, "pipe_") || strings.HasPrefix(s.SignalID, "linux_") || strings.HasPrefix(s.SignalID, "persistence-") {
		return "storage_consistency", "Storage or pipeline consistency boundary is incomplete"
	}
	if strings.HasPrefix(s.SignalID, "arch_") {
		return "architecture_signal", "Architecture signal needs a focused design boundary"
	}
	return "unclassified_signal", "Signal is not mapped to a more specific root cause"
}

type panoramaHotspotBucket struct {
	count    int
	severity map[string]int
	patterns map[string]int
	roots    map[string]bool
}

type panoramaSetData struct {
	count   int
	modules map[string]bool
	files   map[string]bool
	ids     map[string]bool
}

func newPanoramaSetData() *panoramaSetData {
	return &panoramaSetData{modules: map[string]bool{}, files: map[string]bool{}, ids: map[string]bool{}}
}

func BuildArchitecturePanorama(signals []crosslang.HighLevelSignal, modules []ModuleShardSummary) ArchitecturePanorama {
	buckets := make(map[string]*panoramaHotspotBucket)
	patternData := make(map[string]*panoramaSetData, len(panoramaPatterns))
	rootData := make(map[string]*panoramaSetData)
	rootLabels := make(map[string]string)
	for _, pattern := range panoramaPatterns {
		patternData[pattern.key] = newPanoramaSetData()
	}
	canonicalAnchors := collectPanoramaCanonicalAnchors(signals)
	seenHints := make(map[string]bool)
	for _, signal := range signals {
		if shouldSkipPanoramaSignal(signal, canonicalAnchors, seenHints) {
			continue
		}
		accumulatePanoramaSignal(signal, modules, buckets, patternData, rootData, rootLabels)
	}
	return ArchitecturePanorama{
		ModuleHotspots: buildPanoramaHotspots(buckets),
		Patterns:       buildPanoramaPatternRows(patternData),
		RootCauses:     buildPanoramaRootCauseRows(rootData, rootLabels),
	}
}

func panoramaModuleFor(file string, modules []ModuleShardSummary) string {
	best := ""
	for _, module := range modules {
		if module.Module == "<root>" {
			continue
		}
		if file == module.Module || strings.HasPrefix(file, strings.TrimSuffix(module.Module, "/")+"/") {
			if len(module.Module) > len(best) {
				best = module.Module
			}
		}
	}
	if best != "" {
		return best
	}
	parts := strings.Split(filepath.ToSlash(file), "/")
	if len(parts) > 1 {
		return parts[0]
	}
	return "<root>"
}

func panoramaSubmoduleFor(file, module string) string {
	dir := filepath.ToSlash(filepath.Dir(file))
	if dir == "." || dir == "" {
		return "."
	}
	if module != "<root>" && (dir == module || strings.HasPrefix(dir, module+"/")) {
		dir = strings.TrimPrefix(strings.TrimPrefix(dir, module), "/")
	}
	if dir == "" {
		return "."
	}
	return dir
}

func panoramaAnchorKey(s crosslang.HighLevelSignal, id string) string {
	return filepath.ToSlash(s.File) + "\x00" + strconv.Itoa(s.LineStart) + "\x00" + id
}

type panoramaSkipRule struct {
	canonical      bool
	legacyOverride string
	nonGoDedup     bool
}

var panoramaSkipRuleTable = sync.OnceValue(func() map[string]panoramaSkipRule {
	return map[string]panoramaSkipRule{
		crosslang.SigArchCrossLayerCoupling:       {canonical: true},
		crosslang.SigArchInterfaceBloat:           {canonical: true},
		crosslang.SigArchNativeCrossLayer:         {legacyOverride: crosslang.SigArchCrossLayerCoupling, nonGoDedup: true},
		crosslang.SigArchNativeInterfaceBloat:     {legacyOverride: crosslang.SigArchInterfaceBloat, nonGoDedup: true},
		crosslang.SigArchFactoryRegistryGap:       {nonGoDedup: true},
		crosslang.SigArchStateMagicInAdapter:      {nonGoDedup: true},
		crosslang.SigArchStateTransitionAsymmetry: {nonGoDedup: true},
	}
})

func collectPanoramaCanonicalAnchors(signals []crosslang.HighLevelSignal) map[string]bool {
	// 同一源码锚点的旧规则与原生证据只在架构报告中合并。
	rules := panoramaSkipRuleTable()
	canonical := make(map[string]bool)
	for _, s := range signals {
		if rules[s.SignalID].canonical {
			canonical[panoramaAnchorKey(s, s.SignalID)] = true
		}
	}
	return canonical
}

func shouldSkipPanoramaSignal(signal crosslang.HighLevelSignal, canonicalAnchors, seenHints map[string]bool) bool {
	rule := panoramaSkipRuleTable()[signal.SignalID]
	if rule.legacyOverride != "" && canonicalAnchors[panoramaAnchorKey(signal, rule.legacyOverride)] {
		return true
	}
	if rule.nonGoDedup && signal.AdapterKind != "go" {
		key := panoramaAnchorKey(signal, signal.SignalID)
		if seenHints[key] {
			return true
		}
		seenHints[key] = true
	}
	return false
}

func accumulatePanoramaSignal(
	signal crosslang.HighLevelSignal,
	modules []ModuleShardSummary,
	buckets map[string]*panoramaHotspotBucket,
	patternData, rootData map[string]*panoramaSetData,
	rootLabels map[string]string,
) {
	module := panoramaModuleFor(signal.File, modules)
	hotspotKey := module + "\x00" + panoramaSubmoduleFor(signal.File, module)
	hotspot := buckets[hotspotKey]
	if hotspot == nil {
		hotspot = &panoramaHotspotBucket{severity: map[string]int{}, patterns: map[string]int{}, roots: map[string]bool{}}
		buckets[hotspotKey] = hotspot
	}
	hotspot.count++
	hotspot.severity[signal.Severity]++
	recordPanoramaSignalPatterns(signal, module, hotspot, patternData)
	rootKey, rootLabel := rootCauseForSignal(signal)
	root := rootData[rootKey]
	if root == nil {
		root = newPanoramaSetData()
		rootData[rootKey] = root
		rootLabels[rootKey] = rootLabel
	}
	root.count++
	root.modules[module] = true
	root.files[signal.File] = true
	root.ids[signal.SignalID] = true
	hotspot.roots[rootKey] = true
}

func recordPanoramaSignalPatterns(signal crosslang.HighLevelSignal, module string, hotspot *panoramaHotspotBucket, patternData map[string]*panoramaSetData) {
	for _, pattern := range patternsForSignal(signal) {
		hotspot.patterns[pattern]++
		patternSet := patternData[pattern]
		if patternSet == nil {
			continue
		}
		patternSet.count++
		patternSet.modules[module] = true
		patternSet.files[signal.File] = true
		patternSet.ids[signal.SignalID] = true
	}
}

func sortedSetKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func buildPanoramaPatternRows(patternData map[string]*panoramaSetData) []ArchitecturePatternRow {
	patterns := make([]ArchitecturePatternRow, 0, len(panoramaPatterns))
	for _, pattern := range panoramaPatterns {
		data := patternData[pattern.key]
		patterns = append(patterns, ArchitecturePatternRow{
			Key:       pattern.key,
			Label:     pattern.label,
			Count:     data.count,
			Modules:   sortedSetKeys(data.modules),
			Files:     sortedSetKeys(data.files),
			SignalIDs: sortedSetKeys(data.ids),
		})
	}
	return patterns
}

func buildPanoramaHotspots(buckets map[string]*panoramaHotspotBucket) []ArchitectureModuleHotspot {
	hotspotKeys := make([]string, 0, len(buckets))
	for key := range buckets {
		hotspotKeys = append(hotspotKeys, key)
	}
	sort.Strings(hotspotKeys)
	hotspots := make([]ArchitectureModuleHotspot, 0, len(hotspotKeys))
	for _, key := range hotspotKeys {
		parts := strings.SplitN(key, "\x00", 2)
		hotspot := buckets[key]
		hotspots = append(hotspots, ArchitectureModuleHotspot{
			Module:         parts[0],
			Submodule:      parts[1],
			FindingCount:   hotspot.count,
			SeverityCounts: hotspot.severity,
			PatternCounts:  hotspot.patterns,
			RootCauses:     sortedSetKeys(hotspot.roots),
		})
	}
	return hotspots
}

func buildPanoramaRootCauseRows(rootData map[string]*panoramaSetData, rootLabels map[string]string) []ArchitectureRootCause {
	rootKeys := make([]string, 0, len(rootData))
	for key := range rootData {
		rootKeys = append(rootKeys, key)
	}
	sort.Strings(rootKeys)
	roots := make([]ArchitectureRootCause, 0, len(rootKeys))
	for _, key := range rootKeys {
		data := rootData[key]
		roots = append(roots, ArchitectureRootCause{
			Key:       key,
			Label:     rootLabels[key],
			Count:     data.count,
			Modules:   sortedSetKeys(data.modules),
			Files:     sortedSetKeys(data.files),
			SignalIDs: sortedSetKeys(data.ids),
		})
	}
	return roots
}
