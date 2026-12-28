package policy

// RuleV2SeveritySpec defines the RFC-001 v1.1 Appendix A-1 severity mapping for one built-in rule.
// Empty stage severities indicate the rule is not bound to that stage by default.
type RuleV2SeveritySpec struct {
	RuleID           string
	PreBalanced      Severity
	InBalanced       Severity
	PostBalanced     Severity
	PreStrict        Severity
	InStrict         Severity
	PostStrict       Severity
	DefaultBalanced  Severity
	DowngradedFromV1 bool
	Notes            string
}

// ApplyPostDesignSeverity 让命令行 strict 和仓库 enforce 也能升级结构问题，保留 off 和更严格的项目设置。
func (p *Policy) ApplyPostDesignSeverity(strict bool) {
	enforce := p.Runtime.EffectiveStopMode() == "enforce"
	if !p.EffectiveStrict(strict) && !enforce {
		return
	}
	for _, rule := range []string{RuleGodStructSRP, RuleExcessiveParamsOptions, RuleStrategyBranchSmell, RuleDesignPatternSmell} {
		current := p.Gates.PostFlight[rule]
		if current == SeverityOff || current == SeverityBlock {
			continue
		}
		if enforce && (rule == RuleGodStructSRP || rule == RuleDesignPatternSmell) {
			p.Gates.PostFlight[rule] = SeverityBlock
		} else if current == SeverityAdvisory {
			p.Gates.PostFlight[rule] = SeverityAuditRequired
		}
	}
}

var v2RuleSeveritySpecs = []RuleV2SeveritySpec{
	// 1. prior_art_check
	{
		RuleID:          RulePriorArtCheck,
		PreBalanced:     SeverityBlock,
		PreStrict:       SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "deterministic Pre-Flight prior-art declaration check",
	},
	// 2. plan_completeness
	{
		RuleID:          RulePlanCompleteness,
		PreBalanced:     SeverityBlock,
		PreStrict:       SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "deterministic Pre-Flight plan required fields check",
	},
	// 3. scope_impact_via_codegraph
	{
		RuleID:          RuleScopeImpactCodeGraph,
		PreBalanced:     SeverityAuditRequired,
		PreStrict:       SeverityAuditRequired,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "depends on structural index coverage; routes to audit",
	},
	// 4. design_pattern_smell
	{
		RuleID:          RuleDesignPatternSmell,
		PreBalanced:     SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		PreStrict:       SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "heuristic architectural smell; never hard-blocks in balanced mode",
	},
	// 5. lsp_contract_risk
	{
		RuleID:          RuleLSPContractRisk,
		PreBalanced:     SeverityBlock,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		PreStrict:       SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "Pre retains block for missing explicit lsp_contracts; code-level routes to audit",
	},
	// 6. target_structural_debt
	{
		RuleID:          RuleTargetStructuralDebt,
		PreBalanced:     SeverityAdvisory,
		PreStrict:       SeverityAuditRequired,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "pre-existing structural debt reminder; never blocks",
	},
	// 7. go_mutex_copy
	{
		RuleID:          RuleGoMutexCopy,
		InBalanced:      SeverityBlock,
		PostBalanced:    SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "deterministic AST/go vet copylocks defect",
	},
	// 8. sql_string_concat_risk
	{
		RuleID:          RuleSQLStringConcatRisk,
		InBalanced:      SeverityBlock,
		PostBalanced:    SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "blocks dynamic non-whitelisted SQL concat in first_party_source only",
	},
	// 9. unwrapped_context_todo_in_prod
	{
		RuleID:          RuleUnwrappedContextTODO,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "routes with missing_deadline_propagation; tests exempted",
	},
	// 10. export_signature_break
	{
		RuleID:          RuleExportSignatureBreak,
		InBalanced:      SeverityBlock,
		PostBalanced:    SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "dual-axis: public true break=block, wire mutation=audit_required, public additive field=advisory, internal additive=pass",
	},
	// 11. high_fan_in_symbol_touched
	{
		RuleID:          RuleHighFanInSymbol,
		InBalanced:      SeverityAdvisory,
		PostBalanced:    SeverityAdvisory,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityAdvisory,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "high fan-in risk notice; does not block",
	},
	// 12. idiomatic_language_tips
	{
		RuleID:          RuleIdiomaticLanguageTips,
		InBalanced:      SeverityAdvisory,
		PostBalanced:    SeverityAdvisory,
		InStrict:        SeverityAdvisory,
		PostStrict:      SeverityAdvisory,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "language idiom suggestions; never blocks",
	},
	// 13. function_complexity_warn
	{
		RuleID:          RuleFunctionComplexityWarn,
		InBalanced:      SeverityAdvisory,
		PostBalanced:    SeverityAdvisory,
		InStrict:        SeverityAdvisory,
		PostStrict:      SeverityAdvisory,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "complexity metric; generated code skipped; never blocks",
	},
	// 14. defer_in_loop_leak (downgraded from v1 block)
	{
		RuleID:           RuleDeferInLoopLeak,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; small bounded loops can be valid",
	},
	// 15. http_client_no_timeout (downgraded from v1 block)
	{
		RuleID:           RuleHTTPNoTimeout,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; callers may use request context or custom transport",
	},
	// 16. http_server_no_timeouts
	{
		RuleID:          RuleHTTPServerNoTimeouts,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "routes to audit for gateway or http.Server timeout verification",
	},
	// 17. unbounded_read_all
	{
		RuleID:          RuleUnboundedReadAll,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "external streams audited/blocked without false-blocking bounded local reads",
	},
	// 18. ignored_error_risk
	{
		RuleID:          RuleIgnoredErrorRisk,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "heuristic ignored error check; distinguishes benign log/format writes",
	},
	// 19. sql_tx_missing_rollback (downgraded from v1 block)
	{
		RuleID:           RuleSQLTxMissingRollback,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; tx ownership may pass to helper closure",
	},
	// 20. lock_without_defer_unlock (downgraded from v1 block)
	{
		RuleID:           RuleLockWithoutDeferUnlock,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; early Unlock before blocking I/O is good practice",
	},
	// 21. timer_leak_in_loop
	{
		RuleID:          RuleTimerLeakInLoop,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "Go 1.23+ time.After GC semantics depend on go.mod version",
	},
	// 22. large_interface_isp
	{
		RuleID:          RuleLargeInterfaceISP,
		InBalanced:      SeverityAdvisory,
		PostBalanced:    SeverityAdvisory,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "interface segregation style metric; never blocks in balanced mode",
	},
	// 23. god_struct_srp
	{
		RuleID:          RuleGodStructSRP,
		InBalanced:      SeverityAdvisory,
		PostBalanced:    SeverityAdvisory,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "struct field/method count heuristic; generated code skipped",
	},
	// 24. dependency_layer_violation
	{
		RuleID:          RuleDependencyLayerRisk,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "explicit project-declared LayerRules import/SQL boundary",
	},
	// 25. excessive_params_options
	{
		RuleID:          RuleExcessiveParamsOptions,
		InBalanced:      SeverityAdvisory,
		PostBalanced:    SeverityAdvisory,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "parameter count style suggestion",
	},
	// 26. mutable_global_state
	{
		RuleID:          RuleMutableGlobalState,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "shared mutable global state reviewed for synchronization",
	},
	// 27. singleton_antipattern
	{
		RuleID:          RuleSingletonAntiPattern,
		InBalanced:      SeverityAdvisory,
		PostBalanced:    SeverityAdvisory,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "architecture style hint; does not block in balanced mode",
	},
	// 28. strategy_branch_smell
	{
		RuleID:          RuleStrategyBranchSmell,
		InBalanced:      SeverityAdvisory,
		PostBalanced:    SeverityAdvisory,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "branch refactoring suggestion; does not block in balanced mode",
	},
	// 29. constructor_returns_interface
	{
		RuleID:          RuleReturnInterfaceSmell,
		InBalanced:      SeverityAdvisory,
		PostBalanced:    SeverityAdvisory,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "Go idiom tip; does not block in balanced mode",
	},
	// 30. float_for_money_risk (downgraded from v1 block)
	{
		RuleID:           RuleFloatForMoneyRisk,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; variable name heuristics can hit display/telemetry stats",
	},
	// 31. weak_crypto_rand
	{
		RuleID:          RuleWeakCryptoRand,
		InBalanced:      SeverityBlock,
		PostBalanced:    SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "blocks math/rand in security token/key/nonce paths on first_party_source",
	},
	// 32. multi_lang_pitfall
	{
		RuleID:          RuleMultiLangPitfall,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "medium-confidence multi-language pitfalls after unified file classification",
	},
	// 33. multi_lang_security
	{
		RuleID:          RuleMultiLangSecurity,
		InBalanced:      SeverityBlock,
		PostBalanced:    SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "blocks explicit security hazards on first_party_source only (post file classification)",
	},
	// 34. missing_tests_for_changed_code
	{
		RuleID:          RuleMissingTestsForChange,
		PostBalanced:    SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "missing unit tests for changed production package; strict may block",
	},
	// 35. build_and_vet
	{
		RuleID:          RuleBuildAndVet,
		PostBalanced:    SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "deterministic go vet ./... + go test -run '^$' ./... compile/vet failure",
	},
	// 36. affected_unit_tests
	{
		RuleID:          RuleAffectedUnitTests,
		PostBalanced:    SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "deterministic unit test failure or bound t.Skip()",
	},
	// 37. targeted_race_on_concurrent_pkg
	{
		RuleID:          RuleTargetedRace,
		PostBalanced:    SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "deterministic go test -race data race detection",
	},
	// 38. plan_vs_code_drift
	{
		RuleID:          RulePlanVsCodeDrift,
		PreBalanced:     SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		PreStrict:       SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "extra files outside plan reviewed; explicit tampering/binding stays ForceBlock",
	},
	// 39. resource_leak_and_err_check (downgraded from v1 block)
	{
		RuleID:           RuleResourceLeakAndErr,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; prevents ownership-transfer false blocks (NEG-05)",
	},
	// 40. goroutine_lifecycle_leak (downgraded from v1 block)
	{
		RuleID:           RuleGoroutineLifecycleLeak,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; process-lifetime workers can be valid",
	},
	// 41. io_inside_lock
	{
		RuleID:          RuleIOInsideLock,
		InBalanced:      SeverityBlock,
		PostBalanced:    SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "same-function deterministic blocking I/O=block; 1-hop cross-function=audit_required",
	},
	// 42. outbox_topic_wiring
	{
		RuleID:          RuleOutboxTopicWiring,
		PostBalanced:    SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "active when outbox constructs/config exist",
	},
	// 43. sql_schema_drift
	{
		RuleID:          RuleSQLSchemaDrift,
		PostBalanced:    SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "SQL schema drift routed to audit; dynamic SQL reports partial coverage",
	},
	// 44. sql_query_in_loop
	{
		RuleID:          RuleSQLQueryInLoop,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "N+1 query audit; avoids blocking small constant loops",
	},
	// 45. unbounded_select
	{
		RuleID:          RuleUnboundedSelect,
		PostBalanced:    SeverityAdvisory,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "unbounded query advisory / large table audit",
	},
	// 46. handler_ctx_detached
	{
		RuleID:          RuleHandlerCtxDetached,
		PostBalanced:    SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "routes to audit to distinguish intentional async detach from bug",
	},
	// 47. init_heavy_io
	{
		RuleID:          RuleInitHeavyIO,
		PostBalanced:    SeverityAdvisory,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "init() blocking I/O reminder",
	},
	// 48. duplication_against_prior
	{
		RuleID:          RuleDuplicationPrior,
		PostBalanced:    SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "prior-art reuse drift audited",
	},
	// 49. perf_bench_regression
	{
		RuleID:          RulePerfBenchRegression,
		PostBalanced:    SeverityAdvisory,
		PostStrict:      SeverityAdvisory,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "benchmark regression advisory",
	},
	// 50. browser_real_e2e_reminder
	{
		RuleID:          RuleBrowserRealE2EReminder,
		PostBalanced:    SeverityAdvisory,
		PostStrict:      SeverityAuditRequired,
		DefaultBalanced: SeverityAdvisory,
		Notes:           "frontend E2E verification reminder",
	},
	// 51. parse_or_io_error
	{
		RuleID:          RuleParseOrIOError,
		PreBalanced:     SeverityBlock,
		InBalanced:      SeverityBlock,
		PostBalanced:    SeverityBlock,
		PreStrict:       SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "fail-closed parse/I/O errors (after minified/vendored classification)",
	},
	// 52. git_scope_error
	{
		RuleID:          RuleGitScopeError,
		PreBalanced:     SeverityBlock,
		PostBalanced:    SeverityBlock,
		PreStrict:       SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "fail-closed git baseline/worktree read error",
	},
	// 53. pre_rule_resolution_missing
	{
		RuleID:          RulePreRuleResolutionMissing,
		PreBalanced:     SeverityAuditRequired,
		PreStrict:       SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "Pre-Flight rule_resolution obligation; strict blocks",
	},
	// 54. sibling_invariant_mismatch
	{
		RuleID:          RuleSiblingInvariantMismatch,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "declarative guard_keys sibling consistency audit",
	},
	// 55. pre_design_redteam_finding
	{
		RuleID:          RulePreDesignRedTeamFinding,
		PreBalanced:     SeverityAuditRequired,
		PreStrict:       SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "Pre-Flight adversarial red-team finding",
	},
	// 56. idempotency_unmarshal_fallthrough (downgraded from v1 block)
	{
		RuleID:           RuleIdempotencyFallthrough,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; depends on decoding protocol semantics",
	},
	// 57. unchecked_type_assertion
	{
		RuleID:          RuleUncheckedTypeAssertion,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "single-value type assertion may be guarded by prior check",
	},
	// 58. tx_rollback_cancellable_ctx
	{
		RuleID:          RuleRollbackContextRisk,
		InBalanced:      SeverityBlock,
		PostBalanced:    SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "deterministic cancellable ctx passed to Rollback(ctx) driver",
	},
	// 59. zip_bomb_header_or_unbounded_read
	{
		RuleID:          RuleZipBombSizeHeader,
		InBalanced:      SeverityBlock,
		PostBalanced:    SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "deterministic unbounded archive read on first_party_source",
	},
	// 60. hardcoded_fallback_secret
	{
		RuleID:          RuleHardcodedFallbackSecret,
		InBalanced:      SeverityBlock,
		PostBalanced:    SeverityBlock,
		InStrict:        SeverityBlock,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityBlock,
		Notes:           "deterministic hardcoded fallback secret on first_party_source; fixtures excluded",
	},
	// 61. sql_no_rows_silent_zero
	{
		RuleID:          RuleEmptyRowsSilentFallback,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "distinguishes valid empty handling from silent zero fallback",
	},
	// 62. non_atomic_check_then_external_call (downgraded from v1 block)
	{
		RuleID:           RuleNonAtomicCheckThenExternal,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; static check cannot prove absence of idempotency key",
	},
	// 63. discarded_constructor_return (downgraded from v1 block)
	{
		RuleID:           RuleDiscardedConstructor,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; constructors may have intentional init side effects",
	},
	// 64. untrusted_host_header_fallback (downgraded from v1 block)
	{
		RuleID:           RuleHostHeaderTrustFallback,
		InBalanced:       SeverityAuditRequired,
		PostBalanced:     SeverityAuditRequired,
		InStrict:         SeverityBlock,
		PostStrict:       SeverityBlock,
		DefaultBalanced:  SeverityAuditRequired,
		DowngradedFromV1: true,
		Notes:            "downgraded from v1 block to audit_required; services behind trusted proxies may read Host legally",
	},
	// 65. sql_repeatable_read_stale_lock
	{
		RuleID:          RuleSQLRepeatableReadStaleLock,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "PostgreSQL REPEATABLE READ snapshot with FOR SHARE or partial-table FOR UPDATE stale sibling read",
	},
	// 66. decimal_sql_double_rounding
	{
		RuleID:          RuleDecimalSQLDoubleRounding,
		InBalanced:      SeverityAuditRequired,
		PostBalanced:    SeverityAuditRequired,
		InStrict:        SeverityAuditRequired,
		PostStrict:      SeverityBlock,
		DefaultBalanced: SeverityAuditRequired,
		Notes:           "SQL nested division/multiplication inside ROUND(..., N) paired with exact (= / <>) comparison",
	},
}

// V2RuleSeverityTable returns a copy of the closed 66-rule v2 severity mapping table (RFC-001 v1.1 Appendix A-1).
func V2RuleSeverityTable() map[string]RuleV2SeveritySpec {
	out := make(map[string]RuleV2SeveritySpec, len(v2RuleSeveritySpecs))
	for _, spec := range v2RuleSeveritySpecs {
		out[spec.RuleID] = spec
	}
	return out
}

// V2RuleSeveritySpecs returns the ordered slice of all 66 Appendix A-1 rule specs.
func V2RuleSeveritySpecs() []RuleV2SeveritySpec {
	out := make([]RuleV2SeveritySpec, len(v2RuleSeveritySpecs))
	copy(out, v2RuleSeveritySpecs)
	return out
}
