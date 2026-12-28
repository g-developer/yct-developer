package policy

import (
	"os"
	"path/filepath"
	"strings"
)

// HardMaxTopK caps all retrieval Top-K values across stages to protect agent context.
const (
	DefaultTopK = 10
	HardMaxTopK = 16
)

// Severity defines the enforcement level of a rule or gate.
type Severity string

const (
	SeverityBlock         Severity = "block"
	SeverityAuditRequired Severity = "audit_required"
	SeverityWarn          Severity = "warn" // compatibility alias for SeverityAuditRequired
	SeverityAdvisory      Severity = "advisory"
	SeverityOff           Severity = "off"
)

// Valid reports whether s is a recognized severity level.
func (s Severity) Valid() bool {
	switch s {
	case SeverityBlock, SeverityAuditRequired, SeverityWarn, SeverityAdvisory, SeverityOff:
		return true
	default:
		return false
	}
}

// Canonical normalizes compatibility aliases (warn -> audit_required).
func (s Severity) Canonical() Severity {
	if s == SeverityWarn {
		return SeverityAuditRequired
	}
	return s
}

// IsAuditRequired reports whether s represents audit_required (or its v1 alias warn).
func (s Severity) IsAuditRequired() bool {
	return s == SeverityAuditRequired || s == SeverityWarn
}

// Equivalent reports whether two severities have identical canonical enforcement semantics.
func (s Severity) Equivalent(other Severity) bool {
	return s.Canonical() == other.Canonical()
}

// Mode defines preset strictness profiles.
type Mode string

const (
	ModeStrict   Mode = "strict"
	ModeBalanced Mode = "balanced"
	ModeFast     Mode = "fast"
)

// Valid reports whether m is a recognized policy preset mode.
func (m Mode) Valid() bool {
	switch m {
	case ModeStrict, ModeBalanced, ModeFast:
		return true
	default:
		return false
	}
}

// Stage identifies one of the three lifecycle gates.
type Stage string

const (
	StagePreFlight  Stage = "pre_flight"
	StageInFlight   Stage = "in_flight"
	StagePostFlight Stage = "post_flight"
)

// Canonical rule identifiers across Pre / In / Post stages.
const (
	// Pre-Flight rules
	RulePriorArtCheck        = "prior_art_check"
	RulePlanCompleteness     = "plan_completeness"
	RuleScopeImpactCodeGraph = "scope_impact_via_codegraph"
	RuleDesignPatternSmell   = "design_pattern_smell"
	RuleLSPContractRisk      = "lsp_contract_risk"
	RuleTargetStructuralDebt = "target_structural_debt"

	// In-Flight & Post-Flight holistic engineering rules
	RuleGoMutexCopy            = "go_mutex_copy"
	RuleSQLStringConcatRisk    = "sql_string_concat_risk"
	RuleUnwrappedContextTODO   = "unwrapped_context_todo_in_prod"
	RuleExportSignatureBreak   = "export_signature_break"
	RuleHighFanInSymbol        = "high_fan_in_symbol_touched"
	RuleIdiomaticLanguageTips  = "idiomatic_language_tips"
	RuleFunctionComplexityWarn = "function_complexity_warn"
	RuleDeferInLoopLeak        = "defer_in_loop_leak"
	RuleHTTPNoTimeout          = "http_client_no_timeout"
	RuleHTTPServerNoTimeouts   = "http_server_no_timeouts"
	RuleUnboundedReadAll       = "unbounded_read_all"
	RuleIgnoredErrorRisk       = "ignored_error_risk"
	RuleSQLTxMissingRollback   = "sql_tx_missing_rollback"
	RuleLockWithoutDeferUnlock = "lock_without_defer_unlock"
	RuleTimerLeakInLoop        = "timer_leak_in_loop"
	RuleLargeInterfaceISP      = "large_interface_isp"
	RuleGodStructSRP           = "god_struct_srp"
	RuleDependencyLayerRisk    = "dependency_layer_violation"
	RuleExcessiveParamsOptions = "excessive_params_options"
	RuleMutableGlobalState     = "mutable_global_state"
	RuleSingletonAntiPattern   = "singleton_antipattern"
	RuleStrategyBranchSmell    = "strategy_branch_smell"
	RuleReturnInterfaceSmell   = "constructor_returns_interface"
	RuleFloatForMoneyRisk      = "float_for_money_risk"
	RuleWeakCryptoRand         = "weak_crypto_rand"
	RuleMultiLangPitfall       = "multi_lang_pitfall"
	RuleMultiLangSecurity      = "multi_lang_security"
	RuleMissingTestsForChange  = "missing_tests_for_changed_code"

	// Post-Flight rules
	RuleBuildAndVet            = "build_and_vet"
	RuleAffectedUnitTests      = "affected_unit_tests"
	RuleTargetedRace           = "targeted_race_on_concurrent_pkg"
	RulePlanVsCodeDrift        = "plan_vs_code_drift"
	RuleResourceLeakAndErr     = "resource_leak_and_err_check"
	RuleGoroutineLifecycleLeak = "goroutine_lifecycle_leak"
	RuleIOInsideLock           = "io_inside_lock"
	RuleOutboxTopicWiring      = "outbox_topic_wiring"
	RuleSQLSchemaDrift         = "sql_schema_drift"
	RuleSQLQueryInLoop         = "sql_query_in_loop"
	RuleUnboundedSelect        = "unbounded_select"
	RuleHandlerCtxDetached     = "handler_ctx_detached"
	RuleInitHeavyIO            = "init_heavy_io"
	RuleDuplicationPrior       = "duplication_against_prior"
	RulePerfBenchRegression    = "perf_bench_regression"
	RuleBrowserRealE2EReminder = "browser_real_e2e_reminder"

	// P0 Truthfulness & Reliability rules
	RuleParseOrIOError = "parse_or_io_error"
	RuleGitScopeError  = "git_scope_error"

	// P1 Pre/Post Contract & Sibling Consistency rules
	RulePreRuleResolutionMissing = "pre_rule_resolution_missing"
	RuleSiblingInvariantMismatch = "sibling_invariant_mismatch"
	RulePreDesignRedTeamFinding  = "pre_design_redteam_finding"

	// P2 Deep Semantic, Concurrency & Security rules
	RuleIdempotencyFallthrough     = "idempotency_unmarshal_fallthrough"
	RuleUncheckedTypeAssertion     = "unchecked_type_assertion"
	RuleRollbackContextRisk        = "tx_rollback_cancellable_ctx"
	RuleZipBombSizeHeader          = "zip_bomb_header_or_unbounded_read"
	RuleHardcodedFallbackSecret    = "hardcoded_fallback_secret"
	RuleEmptyRowsSilentFallback    = "sql_no_rows_silent_zero"
	RuleNonAtomicCheckThenExternal = "non_atomic_check_then_external_call"
	RuleDiscardedConstructor       = "discarded_constructor_return"
	RuleHostHeaderTrustFallback    = "untrusted_host_header_fallback"
	RuleSQLRepeatableReadStaleLock = "sql_repeatable_read_stale_lock"
	RuleDecimalSQLDoubleRounding   = "decimal_sql_double_rounding"
)

// KnownRuleIDs returns the canonical set of built-in rule identifiers for policy validation.
func KnownRuleIDs() map[string]bool {
	return map[string]bool{
		RulePriorArtCheck:              true,
		RulePlanCompleteness:           true,
		RuleScopeImpactCodeGraph:       true,
		RuleDesignPatternSmell:         true,
		RuleLSPContractRisk:            true,
		RuleTargetStructuralDebt:       true,
		RuleGoMutexCopy:                true,
		RuleSQLStringConcatRisk:        true,
		RuleUnwrappedContextTODO:       true,
		RuleExportSignatureBreak:       true,
		RuleHighFanInSymbol:            true,
		RuleIdiomaticLanguageTips:      true,
		RuleFunctionComplexityWarn:     true,
		RuleDeferInLoopLeak:            true,
		RuleHTTPNoTimeout:              true,
		RuleHTTPServerNoTimeouts:       true,
		RuleUnboundedReadAll:           true,
		RuleIgnoredErrorRisk:           true,
		RuleSQLTxMissingRollback:       true,
		RuleLockWithoutDeferUnlock:     true,
		RuleTimerLeakInLoop:            true,
		RuleLargeInterfaceISP:          true,
		RuleGodStructSRP:               true,
		RuleDependencyLayerRisk:        true,
		RuleExcessiveParamsOptions:     true,
		RuleMutableGlobalState:         true,
		RuleSingletonAntiPattern:       true,
		RuleStrategyBranchSmell:        true,
		RuleReturnInterfaceSmell:       true,
		RuleFloatForMoneyRisk:          true,
		RuleWeakCryptoRand:             true,
		RuleMultiLangPitfall:           true,
		RuleMultiLangSecurity:          true,
		RuleMissingTestsForChange:      true,
		RuleBuildAndVet:                true,
		RuleAffectedUnitTests:          true,
		RuleTargetedRace:               true,
		RulePlanVsCodeDrift:            true,
		RuleResourceLeakAndErr:         true,
		RuleGoroutineLifecycleLeak:     true,
		RuleIOInsideLock:               true,
		RuleOutboxTopicWiring:          true,
		RuleSQLSchemaDrift:             true,
		RuleSQLQueryInLoop:             true,
		RuleUnboundedSelect:            true,
		RuleHandlerCtxDetached:         true,
		RuleInitHeavyIO:                true,
		RuleDuplicationPrior:           true,
		RulePerfBenchRegression:        true,
		RuleBrowserRealE2EReminder:     true,
		RuleParseOrIOError:             true,
		RuleGitScopeError:              true,
		RulePreRuleResolutionMissing:   true,
		RuleSiblingInvariantMismatch:   true,
		RulePreDesignRedTeamFinding:    true,
		RuleIdempotencyFallthrough:     true,
		RuleUncheckedTypeAssertion:     true,
		RuleRollbackContextRisk:        true,
		RuleZipBombSizeHeader:          true,
		RuleHardcodedFallbackSecret:    true,
		RuleEmptyRowsSilentFallback:    true,
		RuleNonAtomicCheckThenExternal: true,
		RuleDiscardedConstructor:       true,
		RuleHostHeaderTrustFallback:    true,
		RuleSQLRepeatableReadStaleLock: true,
		RuleDecimalSQLDoubleRounding:   true,
	}
}

// RetrievalConfig governs Qdrant hybrid search, reranking, and context budget.
type RetrievalConfig struct {
	QdrantURL          string                  `yaml:"qdrant_url" json:"qdrant_url"`
	Collection         string                  `yaml:"collection" json:"collection"`
	MetaCollection     string                  `yaml:"meta_collection,omitempty" json:"meta_collection,omitempty"`
	CandidatePoolK     int                     `yaml:"candidate_pool_k" json:"candidate_pool_k"`
	TopK               int                     `yaml:"top_k" json:"top_k"`
	MaxTopK            int                     `yaml:"max_top_k" json:"max_top_k"`
	DedupWithinSession bool                    `yaml:"dedup_within_session" json:"dedup_within_session"`
	TimeoutMS          int                     `yaml:"timeout_ms" json:"timeout_ms"`
	KnowledgeDirs      []string                `yaml:"knowledge_dirs,omitempty" json:"knowledge_dirs,omitempty"`
	StageWeights       map[string]StageWeights `yaml:"stage_weights" json:"stage_weights"`
}

// StageWeights adjusts multi-way reranking preferences per stage.
type StageWeights struct {
	ArchitecturePattern  float64 `yaml:"architecture_pattern,omitempty" json:"architecture_pattern,omitempty"`
	ContractReuse        float64 `yaml:"contract_reuse,omitempty" json:"contract_reuse,omitempty"`
	Pitfall              float64 `yaml:"pitfall,omitempty" json:"pitfall,omitempty"`
	LanguagePitfall      float64 `yaml:"language_pitfall,omitempty" json:"language_pitfall,omitempty"`
	IdiomPattern         float64 `yaml:"idiom_pattern,omitempty" json:"idiom_pattern,omitempty"`
	DefectAudit          float64 `yaml:"defect_audit,omitempty" json:"defect_audit,omitempty"`
	ConformancePlanDrift float64 `yaml:"conformance_plan_drift,omitempty" json:"conformance_plan_drift,omitempty"`
}

// LayerRule enforces Clean Architecture import and SQL schema boundaries.
type LayerRule struct {
	LayerPathMatch      string   `yaml:"layer_path_match" json:"layer_path_match"`                               // e.g. "/domain/", "/kernel/"
	AllowImports        []string `yaml:"allow_imports,omitempty" json:"allow_imports,omitempty"`                 // optional prefix/substring allow-list for module imports
	ForbiddenImports    []string `yaml:"forbidden_imports,omitempty" json:"forbidden_imports,omitempty"`         // substring matches in import path
	ForbiddenSQLSchemas []string `yaml:"forbidden_sql_schemas,omitempty" json:"forbidden_sql_schemas,omitempty"` // forbidden SQL schema references (e.g. "private_schema.")
}

// DefaultDomainVocab returns generic, business-agnostic domain keywords used when runtime.domain_vocab is unset.
func DefaultDomainVocab() []string {
	return []string{
		"idempotency",
		"transaction",
		"workflow",
		"state_machine",
		"payment",
		"settlement",
		"outbox",
		"lease",
		"webhook",
		"hmac",
	}
}

// DefaultGuardKeys returns generic sibling-method guard markers used when runtime.guard_keys is unset.
func DefaultGuardKeys() []string {
	return []string{
		"idempotency_key",
		"op_receipt",
	}
}

// RuntimeConfig defines external tool integration, structural thresholds, and layering boundaries.
type RuntimeConfig struct {
	YctCADegradeIfStale   bool        `yaml:"yct_ca_degrade_if_stale" json:"yct_ca_degrade_if_stale"`
	FailOnDegradedCA      bool        `yaml:"fail_on_degraded_yct_ca,omitempty" json:"fail_on_degraded_yct_ca,omitempty"`
	ReviewerCmd           string      `yaml:"reviewer_cmd,omitempty" json:"reviewer_cmd,omitempty"`
	ReviewerArgv          []string    `yaml:"reviewer_argv,omitempty" json:"reviewer_argv,omitempty"`
	ReviewerTimeoutMS     int         `yaml:"reviewer_timeout_ms,omitempty" json:"reviewer_timeout_ms,omitempty"`
	ReviewerFailMode      string      `yaml:"reviewer_fail_mode,omitempty" json:"reviewer_fail_mode,omitempty"`
	ConfidenceFloor       string      `yaml:"confidence_floor,omitempty" json:"confidence_floor,omitempty"`
	FanInWarnThreshold    int         `yaml:"fan_in_warn_threshold" json:"fan_in_warn_threshold"`
	MaxFuncLines          int         `yaml:"max_func_lines" json:"max_func_lines"`
	MaxNestingDepth       int         `yaml:"max_nesting_depth" json:"max_nesting_depth"`
	MaxStructFields       int         `yaml:"max_struct_fields" json:"max_struct_fields"`
	MaxTypeMethods        int         `yaml:"max_type_methods" json:"max_type_methods"`
	MaxFuncParams         int         `yaml:"max_func_params" json:"max_func_params"`
	ScopeDriftExtraMax    int         `yaml:"scope_drift_extra_files" json:"scope_drift_extra_files"`
	DomainVocab           []string    `yaml:"domain_vocab,omitempty" json:"domain_vocab,omitempty"`
	GuardKeys             []string    `yaml:"guard_keys,omitempty" json:"guard_keys,omitempty"`
	ThirdPartyDirs        []string    `yaml:"third_party_dirs,omitempty" json:"third_party_dirs,omitempty"`
	OutboxProducerCalls   []string    `yaml:"outbox_producer_calls,omitempty" json:"outbox_producer_calls,omitempty"`
	OutboxConsumerMarkers []string    `yaml:"outbox_consumer_markers,omitempty" json:"outbox_consumer_markers,omitempty"`
	LayerRules            []LayerRule `yaml:"layer_rules,omitempty" json:"layer_rules,omitempty"`
	StopMode              string      `yaml:"stop_mode,omitempty" json:"stop_mode,omitempty"`
	MaxStopContinuations  int         `yaml:"max_stop_continuations,omitempty" json:"max_stop_continuations,omitempty"`
	AllowDeferredStopPass bool        `yaml:"allow_deferred_stop_pass,omitempty" json:"allow_deferred_stop_pass,omitempty"`
}

// EffectiveStopMode returns configured runtime.stop_mode or the DEC-07 default ("advisory").
func (r RuntimeConfig) EffectiveStopMode() string {
	switch strings.ToLower(strings.TrimSpace(r.StopMode)) {
	case "enforce":
		return "enforce"
	case "advisory":
		return "advisory"
	default:
		return "advisory"
	}
}

// EffectiveMaxStopContinuations returns configured max stop continuations (default 3).
func (r RuntimeConfig) EffectiveMaxStopContinuations() int {
	if r.MaxStopContinuations > 0 {
		return r.MaxStopContinuations
	}
	return 3
}

// EffectiveDomainVocab returns configured runtime.domain_vocab or the generic default vocabulary.
func (r RuntimeConfig) EffectiveDomainVocab() []string {
	if len(r.DomainVocab) > 0 {
		out := make([]string, 0, len(r.DomainVocab))
		for _, v := range r.DomainVocab {
			if t := strings.TrimSpace(v); t != "" {
				out = append(out, t)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return DefaultDomainVocab()
}

// EffectiveGuardKeys returns configured runtime.guard_keys or the generic default guard markers.
func (r RuntimeConfig) EffectiveGuardKeys() []string {
	if len(r.GuardKeys) > 0 {
		out := make([]string, 0, len(r.GuardKeys))
		for _, v := range r.GuardKeys {
			if t := strings.TrimSpace(v); t != "" {
				out = append(out, t)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return DefaultGuardKeys()
}

// CIConfig controls automatic strict enforcement in CI environments.
type CIConfig struct {
	StrictRequired bool `yaml:"strict_required" json:"strict_required"`
}

// IsCIEnvironment reports whether standard CI environment variables indicate a CI runner.
func IsCIEnvironment() bool {
	ciVal := strings.TrimSpace(os.Getenv("CI"))
	if strings.EqualFold(ciVal, "true") || ciVal == "1" {
		return true
	}
	for _, k := range []string{"GITHUB_ACTIONS", "GITLAB_CI"} {
		v := strings.TrimSpace(os.Getenv(k))
		if v != "" && !strings.EqualFold(v, "false") && v != "0" {
			return true
		}
	}
	return false
}

// ExecutionLimits throttles parallel build/test tools across languages to prevent host OOM.
type ExecutionLimits struct {
	Nice            int                               `yaml:"nice" json:"nice"`
	MaxParallelJobs int                               `yaml:"max_parallel_jobs" json:"max_parallel_jobs"`
	StepTimeoutS    int                               `yaml:"step_timeout_s,omitempty" json:"step_timeout_s,omitempty"`
	Languages       map[string]LanguageExecutionLimit `yaml:"languages" json:"languages"`
}

// LanguageExecutionLimit defines per-language concurrency and memory safeguards.
type LanguageExecutionLimit struct {
	Enabled           bool              `yaml:"enabled" json:"enabled"`
	Jobs              int               `yaml:"jobs,omitempty" json:"jobs,omitempty"`                             // C/C++ make/cmake/ctest -jN
	MaxProcs          int               `yaml:"max_procs,omitempty" json:"max_procs,omitempty"`                   // Go GOMAXPROCS
	BuildParallel     int               `yaml:"build_parallel,omitempty" json:"build_parallel,omitempty"`         // Go -p N
	TestCPU           int               `yaml:"test_cpu,omitempty" json:"test_cpu,omitempty"`                     // Go -cpu N
	MaxWorkers        int               `yaml:"max_workers,omitempty" json:"max_workers,omitempty"`               // Java/Vitest --max-workers / -T
	MaxHeapMB         int               `yaml:"max_heap_mb,omitempty" json:"max_heap_mb,omitempty"`               // JVM -XmxNm
	UVThreadpoolSize  int               `yaml:"uv_threadpool_size,omitempty" json:"uv_threadpool_size,omitempty"` // Node UV_THREADPOOL_SIZE
	NodeMaxOldSpaceMB int               `yaml:"node_max_old_space_mb,omitempty" json:"node_max_old_space_mb,omitempty"`
	Env               map[string]string `yaml:"env,omitempty" json:"env,omitempty"` // Extra custom per-language env
}

// LanguageLimit returns the configured limit for lang, falling back to MaxParallelJobs.
func (e ExecutionLimits) LanguageLimit(lang string) LanguageExecutionLimit {
	key := strings.ToLower(strings.TrimSpace(lang))
	lim, ok := e.Languages[key]
	if !ok {
		fallback := e.MaxParallelJobs
		if fallback <= 0 {
			fallback = 2
		}
		return LanguageExecutionLimit{
			Enabled:       true,
			Jobs:          fallback,
			MaxProcs:      fallback,
			BuildParallel: fallback,
			TestCPU:       fallback,
			MaxWorkers:    fallback,
		}
	}
	if lim.Jobs <= 0 && e.MaxParallelJobs > 0 {
		lim.Jobs = e.MaxParallelJobs
	}
	return lim
}

// GatesConfig holds per-stage rule severities.
type GatesConfig struct {
	PreFlight  map[string]Severity `yaml:"pre_flight" json:"pre_flight"`
	InFlight   map[string]Severity `yaml:"in_flight" json:"in_flight"`
	PostFlight map[string]Severity `yaml:"post_flight" json:"post_flight"`
}

// Policy represents the effective merged yct-developer enforcement & retrieval policy.
type Policy struct {
	Version         int             `yaml:"version" json:"version"`
	Mode            Mode            `yaml:"mode" json:"mode"`
	CI              CIConfig        `yaml:"ci,omitempty" json:"ci,omitempty"`
	Retrieval       RetrievalConfig `yaml:"retrieval" json:"retrieval"`
	Runtime         RuntimeConfig   `yaml:"runtime" json:"runtime"`
	ExecutionLimits ExecutionLimits `yaml:"execution_limits" json:"execution_limits"`
	Gates           GatesConfig     `yaml:"gates" json:"gates"`
}

// EffectiveStrict reports whether strict exit enforcement is active via explicit flag, strict mode, or CI auto-strict.
func (p Policy) EffectiveStrict(explicitStrict bool) bool {
	return explicitStrict || p.Mode == ModeStrict || (p.CI.StrictRequired && IsCIEnvironment())
}

// DefaultPolicy returns the initialized balanced policy with Top-K=10 (<=16).
func DefaultPolicy() Policy {
	return ForMode(ModeBalanced)
}

func defaultRetrievalConfig() RetrievalConfig {
	return RetrievalConfig{
		QdrantURL:          "http://127.0.0.1:6333",
		Collection:         "yct_rules_v1",
		MetaCollection:     "yct_meta_v1",
		CandidatePoolK:     40,
		TopK:               DefaultTopK,
		MaxTopK:            HardMaxTopK,
		DedupWithinSession: true,
		TimeoutMS:          1200,
		StageWeights: map[string]StageWeights{
			string(StagePreFlight): {
				ArchitecturePattern: 0.45,
				ContractReuse:       0.30,
				Pitfall:             0.25,
				DefectAudit:         0.35,
				LanguagePitfall:     0.25,
				IdiomPattern:        0.15,
			},
			string(StageInFlight): {
				LanguagePitfall: 0.60,
				IdiomPattern:    0.30,
				ContractReuse:   0.10,
				DefectAudit:     0.35,
			},
			string(StagePostFlight): {
				DefectAudit:          0.70,
				ConformancePlanDrift: 0.30,
				LanguagePitfall:      0.25,
			},
		},
	}
}

func defaultRuntimeConfig(th StructuralThresholds) RuntimeConfig {
	return RuntimeConfig{
		YctCADegradeIfStale: true,
		FanInWarnThreshold:  10,
		MaxFuncLines:        th.MaxFuncLines,
		MaxNestingDepth:     th.MaxNestingDepth,
		MaxStructFields:     th.MaxStructFields,
		MaxTypeMethods:      th.MaxTypeMethods,
		MaxFuncParams:       th.MaxFuncParams,
		ScopeDriftExtraMax:  2,
		DomainVocab:         DefaultDomainVocab(),
		GuardKeys:           DefaultGuardKeys(),
		LayerRules: []LayerRule{
			{
				LayerPathMatch:   "/kernel/",
				ForbiddenImports: []string{"net/http", "database/sql", "github.com/jackc/pgx", "github.com/redis/", "/adapter/"},
			},
			{
				LayerPathMatch:   "/domain/",
				ForbiddenImports: []string{"net/http", "database/sql", "github.com/jackc/pgx", "github.com/redis/", "/adapter/"},
			},
			{
				LayerPathMatch:   "/ports/",
				ForbiddenImports: []string{"net/http", "database/sql", "github.com/jackc/pgx", "github.com/redis/", "/adapter/", "/cmd/"},
			},
			{
				LayerPathMatch:   "/pkg/",
				ForbiddenImports: []string{"/adapter/", "/app/", "/cmd/"},
			},
		},
	}
}

func defaultExecutionLimits() ExecutionLimits {
	return ExecutionLimits{
		Nice:            15,
		MaxParallelJobs: 2,
		StepTimeoutS:    120,
		Languages: map[string]LanguageExecutionLimit{
			"go":       {Enabled: true, MaxProcs: 2, BuildParallel: 2, TestCPU: 2},
			"c":        {Enabled: true, Jobs: 2},
			"cpp":      {Enabled: true, Jobs: 2},
			"java":     {Enabled: true, MaxWorkers: 2, MaxHeapMB: 4096},
			"python":   {Enabled: true, MaxWorkers: 2},
			"frontend": {Enabled: true, MaxWorkers: 2, UVThreadpoolSize: 2, NodeMaxOldSpaceMB: 6144},
		},
	}
}

// ForMode returns the baseline policy for the given preset mode.
func ForMode(mode Mode) Policy {
	th := DefaultStructuralThresholds()
	p := Policy{
		Version:         1,
		Mode:            ModeBalanced,
		CI:              CIConfig{StrictRequired: true},
		Retrieval:       defaultRetrievalConfig(),
		Runtime:         defaultRuntimeConfig(th),
		ExecutionLimits: defaultExecutionLimits(),
		Gates: GatesConfig{
			PreFlight:  make(map[string]Severity),
			InFlight:   make(map[string]Severity),
			PostFlight: make(map[string]Severity),
		},
	}
	applyV2PresetSeverities(&p, false)
	switch mode {
	case ModeStrict:
		p.Mode = ModeStrict
		p.Runtime.ReviewerFailMode = "block"
		applyV2PresetSeverities(&p, true)
	case ModeFast:
		p.Mode = ModeFast
		p.Gates.PreFlight[RulePriorArtCheck] = SeverityAuditRequired
		p.Gates.PreFlight[RulePlanCompleteness] = SeverityAuditRequired
		p.Gates.PostFlight[RuleTargetedRace] = SeverityAuditRequired
		p.Gates.PostFlight[RuleBrowserRealE2EReminder] = SeverityAdvisory
	}
	return p
}

func applyV2PresetSeverities(p *Policy, strict bool) {
	for _, spec := range v2RuleSeveritySpecs {
		pre, in, post := spec.PreBalanced, spec.InBalanced, spec.PostBalanced
		if strict {
			pre, in, post = spec.PreStrict, spec.InStrict, spec.PostStrict
		}
		if pre != "" {
			p.Gates.PreFlight[spec.RuleID] = pre.Canonical()
		}
		if in != "" {
			p.Gates.InFlight[spec.RuleID] = in.Canonical()
		}
		if post != "" {
			p.Gates.PostFlight[spec.RuleID] = post.Canonical()
		}
	}
}

// SeverityFor returns the configured canonical severity for a rule within stage, falling back safely without downgrading InFlight blocks.
func (p *Policy) SeverityFor(stage Stage, ruleID string, fallback Severity) Severity {
	var m map[string]Severity
	switch stage {
	case StagePreFlight:
		m = p.Gates.PreFlight
	case StageInFlight:
		m = p.Gates.InFlight
	case StagePostFlight:
		m = p.Gates.PostFlight
	}
	if sev, ok := m[ruleID]; ok {
		return sev.Canonical()
	}
	baseFallback := ruleFallbackSeverity(ruleID).Canonical()
	if fallback.Valid() && severityRank(fallback) > severityRank(baseFallback) {
		baseFallback = fallback.Canonical()
	}
	if stage == StagePostFlight {
		if inSev, ok := p.Gates.InFlight[ruleID]; ok && severityRank(inSev) > severityRank(baseFallback) {
			return inSev.Canonical()
		}
	}
	return baseFallback
}

// GlobalPolicyPath returns the default global policy path (~/.yct-dev/policy.yaml).
func GlobalPolicyPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".yct-dev", "policy.yaml"), nil
}

// ProjectPolicyPath returns <root>/.yct-dev/policy.yaml.
func ProjectPolicyPath(root string) string {
	return filepath.Join(root, ".yct-dev", "policy.yaml")
}

// AltProjectPolicyPath returns the optional shorthand project policy path <root>/.yct/policy.yaml.
func AltProjectPolicyPath(root string) string {
	return filepath.Join(root, ".yct", "policy.yaml")
}
