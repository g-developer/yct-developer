package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDesignSeverityPreservesOrdinaryHelpers(t *testing.T) {
	for _, mode := range []Mode{ModeBalanced, ModeStrict} {
		pol := ForMode(mode)
		for _, rule := range []string{RuleFunctionComplexityWarn, RuleGodStructSRP, RuleExcessiveParamsOptions, RuleStrategyBranchSmell} {
			want := SeverityAdvisory
			if mode == ModeStrict && rule != RuleFunctionComplexityWarn {
				want = SeverityAuditRequired
			}
			if got := pol.SeverityFor(StagePostFlight, rule, ""); got != want {
				t.Errorf("%s %s severity = %s, want %s", mode, rule, got, want)
			}
		}
	}
}

func TestDefaultPolicyInvariants(t *testing.T) {
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("DefaultPolicy failed validation: %v", err)
	}
	if p.Retrieval.TopK != 10 {
		t.Fatalf("expected default top_k=10, got %d", p.Retrieval.TopK)
	}
	if p.Retrieval.MaxTopK != 16 {
		t.Fatalf("expected default max_top_k=16, got %d", p.Retrieval.MaxTopK)
	}
	goLim := p.ExecutionLimits.LanguageLimit("go")
	if goLim.MaxProcs != 2 || goLim.BuildParallel != 2 || goLim.TestCPU != 2 || p.ExecutionLimits.Nice != 15 {
		t.Fatalf("unexpected Go execution limits: global=%+v go=%+v", p.ExecutionLimits, goLim)
	}
	cppLim := p.ExecutionLimits.LanguageLimit("cpp")
	javaLim := p.ExecutionLimits.LanguageLimit("java")
	if cppLim.Jobs != 2 || javaLim.MaxWorkers != 2 || javaLim.MaxHeapMB != 4096 {
		t.Fatalf("unexpected multi-language limits: cpp=%+v java=%+v", cppLim, javaLim)
	}
}

func TestTopKHardCapValidation(t *testing.T) {
	p := DefaultPolicy()
	p.Retrieval.MaxTopK = 17
	if err := p.Validate(); err == nil {
		t.Fatal("expected error when max_top_k > 16")
	}

	p = DefaultPolicy()
	p.Retrieval.TopK = 16
	if err := p.Validate(); err != nil {
		t.Fatalf("expected top_k=16 to be valid, got %v", err)
	}

	p = DefaultPolicy()
	p.Retrieval.TopK = 17
	if err := p.Validate(); err == nil {
		t.Fatal("expected error when top_k > max_top_k")
	}
}

func TestProjectOverlayMergesPartiallyAndPreservesDefaults(t *testing.T) {
	tmp := t.TempDir()
	projDir := filepath.Join(tmp, ".yct-dev")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	yamlCfg := `
retrieval:
  top_k: 12
execution_limits:
  languages:
    cpp:
      jobs: 4
    java:
      max_heap_mb: 8192
gates:
  post_flight:
    io_inside_lock: block
    perf_bench_regression: off
`
	if err := os.WriteFile(filepath.Join(projDir, "policy.yaml"), []byte(yamlCfg), 0o644); err != nil {
		t.Fatal(err)
	}

	eff, sources, err := LoadEffective(tmp)
	if err != nil {
		t.Fatalf("LoadEffective failed: %v", err)
	}
	if len(sources) == 0 {
		t.Fatal("expected project policy path in sources")
	}
	if eff.Retrieval.TopK != 12 {
		t.Fatalf("expected overlaid top_k=12, got %d", eff.Retrieval.TopK)
	}
	if eff.ExecutionLimits.LanguageLimit("cpp").Jobs != 4 || eff.ExecutionLimits.LanguageLimit("java").MaxHeapMB != 8192 {
		t.Fatalf("expected overlaid cpp/java limits, got %+v", eff.ExecutionLimits.Languages)
	}
	if eff.ExecutionLimits.LanguageLimit("go").MaxProcs != 2 {
		t.Fatal("expected untouched go max_procs to remain 2")
	}
	if eff.SeverityFor(StagePostFlight, RuleIOInsideLock, SeverityWarn) != SeverityBlock {
		t.Fatal("expected io_inside_lock escalated to block")
	}
	if eff.SeverityFor(StagePostFlight, RulePerfBenchRegression, SeverityAdvisory) != SeverityOff {
		t.Fatal("expected perf_bench_regression disabled")
	}
	if eff.SeverityFor(StagePostFlight, RuleBuildAndVet, SeverityBlock) != SeverityBlock {
		t.Fatal("expected untouched build_and_vet to stay block")
	}
}

func TestWriteDefaultAndParseInlineAllow(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "policy.yaml")
	if err := WriteDefault(target, false); err != nil {
		t.Fatalf("WriteDefault failed: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "top_k: 10") || !strings.Contains(string(data), "max_top_k: 16") {
		t.Fatalf("written yaml missing expected top_k/max_top_k:\n%s", string(data))
	}
	if err := WriteDefault(target, false); err == nil {
		t.Fatal("expected overwrite guard to reject second write without --force")
	}

	allow, ok := ParseInlineAllow(`mu.Lock() // yct-dev:allow io_inside_lock reason="fast mmap write guarded by lock"`)
	if !ok {
		t.Fatal("expected ParseInlineAllow to match")
	}
	if allow.RuleID != "io_inside_lock" || !strings.Contains(allow.Reason, "fast mmap") {
		t.Fatalf("unexpected allow parse: %+v", allow)
	}
}

func TestValidateRejectsUnknownRuleIDAndPreservesInFlightBlock(t *testing.T) {
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("default policy failed validate: %v", err)
	}
	w := p.Retrieval.StageWeights[string(StagePreFlight)]
	if w.DefectAudit <= 0 || w.LanguagePitfall <= 0 {
		t.Fatalf("expected non-zero DefectAudit/LanguagePitfall in PreFlight weights, got %+v", w)
	}
	// SeverityFor in PostFlight must not silently downgrade an InFlight block rule.
	if sev := p.SeverityFor(StagePostFlight, RuleGoMutexCopy, SeverityAdvisory); sev != SeverityBlock {
		t.Fatalf("expected block parity in PostFlight for go_mutex_copy, got %s", sev)
	}
	// Appendix A-1 row 56: idempotency_unmarshal_fallthrough is downgraded to audit_required in v2 balanced mode (block in strict).
	if sev := p.SeverityFor(StagePostFlight, RuleIdempotencyFallthrough, SeverityAdvisory); sev != SeverityAuditRequired {
		t.Fatalf("expected v2 balanced audit_required for idempotency_unmarshal_fallthrough, got %s", sev)
	}

	pBad := DefaultPolicy()
	pBad.Gates.PreFlight["nonexistent_typo_rule"] = SeverityBlock
	if err := pBad.Validate(); err == nil {
		t.Fatal("expected Validate() to reject unknown rule ID")
	}

	pCustom := DefaultPolicy()
	pCustom.Gates.PostFlight["custom_op_receipt_guard"] = SeverityWarn
	if err := pCustom.Validate(); err != nil {
		t.Fatalf("expected custom_* rule to validate cleanly, got %v", err)
	}

	// Verify v2 Appendix A-1 severities in default balanced mode.
	for _, r := range []struct {
		stage Stage
		rule  string
		want  Severity
	}{
		{StagePreFlight, RuleLSPContractRisk, SeverityBlock},
		{StageInFlight, RuleIOInsideLock, SeverityBlock},
		{StageInFlight, RuleGoroutineLifecycleLeak, SeverityAuditRequired},
		{StageInFlight, RuleLockWithoutDeferUnlock, SeverityAuditRequired},
		{StagePostFlight, RuleSiblingInvariantMismatch, SeverityAuditRequired},
		{StagePostFlight, RuleIOInsideLock, SeverityBlock},
		{StagePostFlight, RuleStrategyBranchSmell, SeverityAdvisory},
		{StagePostFlight, RuleLargeInterfaceISP, SeverityAdvisory},
		{StagePostFlight, RuleMutableGlobalState, SeverityAuditRequired},
		{StagePostFlight, RuleReturnInterfaceSmell, SeverityAdvisory},
	} {
		if got := p.SeverityFor(r.stage, r.rule, SeverityAdvisory); got != r.want {
			t.Fatalf("expected %s.%s=%s, got %s", r.stage, r.rule, r.want, got)
		}
	}
}

func TestModeStrictTwoPhaseAndStrictYAMLRejectsTypos(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	gPath, err := GlobalPolicyPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteDefault(gPath, true); err != nil {
		t.Fatal(err)
	}
	globalRaw, err := os.ReadFile(gPath)
	if err != nil {
		t.Fatal(err)
	}
	// Switching only mode: strict on WriteDefault template must actually apply strict preset.
	strictGlobal := strings.Replace(string(globalRaw), "mode: balanced", "mode: strict", 1) + "\ngates:\n  post_flight:\n    perf_bench_regression: off\n"
	if err := os.WriteFile(gPath, []byte(strictGlobal), 0o644); err != nil {
		t.Fatal(err)
	}

	repo := t.TempDir()
	eff, sources, err := LoadEffective(repo)
	if err != nil {
		t.Fatalf("LoadEffective failed: %v (sources=%v)", err, sources)
	}
	if eff.Mode != ModeStrict {
		t.Fatalf("expected ModeStrict, got %s", eff.Mode)
	}
	if eff.SeverityFor(StagePostFlight, RuleDuplicationPrior, SeverityAdvisory) != SeverityBlock {
		t.Fatalf("expected duplication_against_prior=block in strict mode")
	}
	if eff.SeverityFor(StageInFlight, RuleUnboundedReadAll, SeverityAdvisory) != SeverityBlock {
		t.Fatalf("expected unbounded_read_all=block in strict mode")
	}
	if eff.SeverityFor(StagePostFlight, RulePerfBenchRegression, SeverityBlock) != SeverityOff {
		t.Fatalf("expected explicit global override perf_bench_regression=off preserved in two-phase merge")
	}

	// Project mode switch preserves global custom overrides rather than clobbering them.
	pPath := ProjectPolicyPath(repo)
	if err := os.MkdirAll(filepath.Dir(pPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pPath, []byte("version: 1\nmode: balanced\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	effProj, _, err := LoadEffective(repo)
	if err != nil {
		t.Fatalf("LoadEffective with project mode override failed: %v", err)
	}
	if effProj.SeverityFor(StagePostFlight, RulePerfBenchRegression, SeverityBlock) != SeverityOff {
		t.Fatalf("expected global custom override preserved when project changes mode")
	}

	// KnownFields(true) rejects typos cleanly.
	p2 := DefaultPolicy()
	if err := p2.ApplyOverlay([]byte("version: 1\nretrival:\n  top_k: 5\n")); err == nil {
		t.Fatal("expected KnownFields(true) to reject unknown YAML field 'retrival'")
	}

	// Pre/In non-advisory severity fallback check when rule removed from map.
	p3 := DefaultPolicy()
	delete(p3.Gates.PreFlight, RuleParseOrIOError)
	if got := p3.SeverityFor(StagePreFlight, RuleParseOrIOError, SeverityAdvisory); got != SeverityBlock {
		t.Fatalf("expected ruleFallbackSeverity safety to keep parse_or_io_error=block, got %s", got)
	}
}

func TestEveryKnownRuleHasV2SeverityRow(t *testing.T) {
	known := KnownRuleIDs()
	table := V2RuleSeverityTable()
	specs := V2RuleSeveritySpecs()

	if len(known) != 66 {
		t.Fatalf("expected exactly 66 KnownRuleIDs, got %d", len(known))
	}
	if len(specs) != len(table) {
		t.Fatalf("duplicate rule ID detected in v2RuleSeveritySpecs: specs=%d unique=%d", len(specs), len(table))
	}
	if len(table) != len(known) {
		t.Fatalf("v2 severity table size (%d) != KnownRuleIDs size (%d)", len(table), len(known))
	}
	for id := range known {
		spec, ok := table[id]
		if !ok {
			t.Fatalf("KnownRuleID %q is missing from V2RuleSeverityTable", id)
		}
		if !spec.DefaultBalanced.Valid() {
			t.Fatalf("rule %q has invalid DefaultBalanced severity %q", id, spec.DefaultBalanced)
		}
		if spec.PreBalanced == "" && spec.InBalanced == "" && spec.PostBalanced == "" {
			t.Fatalf("rule %q has no balanced stage severity binding", id)
		}
		if spec.PreStrict == "" && spec.InStrict == "" && spec.PostStrict == "" {
			t.Fatalf("rule %q has no strict stage severity binding", id)
		}
	}
	for id := range table {
		if !known[id] {
			t.Fatalf("V2RuleSeverityTable contains unknown rule ID %q not in KnownRuleIDs()", id)
		}
	}

	// Verify the 10 heuristic rules explicitly downgraded from v1 block to v2 audit_required in Balanced mode.
	downgraded := []string{
		RuleDeferInLoopLeak,
		RuleHTTPNoTimeout,
		RuleSQLTxMissingRollback,
		RuleLockWithoutDeferUnlock,
		RuleFloatForMoneyRisk,
		RuleResourceLeakAndErr,
		RuleGoroutineLifecycleLeak,
		RuleIdempotencyFallthrough,
		RuleNonAtomicCheckThenExternal,
		RuleDiscardedConstructor,
		RuleHostHeaderTrustFallback,
	}
	bal := ForMode(ModeBalanced)
	strict := ForMode(ModeStrict)
	for _, id := range downgraded {
		spec := table[id]
		if !spec.DowngradedFromV1 || spec.DefaultBalanced != SeverityAuditRequired {
			t.Fatalf("expected rule %q marked downgraded to audit_required in Appendix A-1, got %+v", id, spec)
		}
		if got := bal.SeverityFor(StageInFlight, id, SeverityAdvisory); got != SeverityAuditRequired {
			t.Fatalf("expected balanced InFlight %q = audit_required, got %s", id, got)
		}
		if got := bal.SeverityFor(StagePostFlight, id, SeverityAdvisory); got != SeverityAuditRequired {
			t.Fatalf("expected balanced PostFlight %q = audit_required, got %s", id, got)
		}
		if got := strict.SeverityFor(StagePostFlight, id, SeverityAdvisory); got != SeverityBlock {
			t.Fatalf("expected strict PostFlight %q = block, got %s", id, got)
		}
	}
}

func TestWarnAliasesAuditRequired(t *testing.T) {
	if !SeverityWarn.Valid() || !SeverityAuditRequired.Valid() {
		t.Fatal("expected both warn and audit_required to be valid severities")
	}
	if SeverityWarn.Canonical() != SeverityAuditRequired {
		t.Fatalf("expected SeverityWarn.Canonical() == audit_required, got %q", SeverityWarn.Canonical())
	}
	if !SeverityWarn.Equivalent(SeverityAuditRequired) || !SeverityAuditRequired.Equivalent(SeverityWarn) {
		t.Fatal("expected warn and audit_required to be semantically equivalent")
	}
	if !SeverityWarn.IsAuditRequired() || !SeverityAuditRequired.IsAuditRequired() {
		t.Fatal("expected IsAuditRequired true for both warn and audit_required")
	}

	// Legacy .yct-dev/policy.yaml using "warn", "off", "advisory", "block" must load with zero breakage and map warn -> audit_required.
	home := t.TempDir()
	t.Setenv("HOME", home)
	repo := t.TempDir()
	projDir := filepath.Join(repo, ".yct-dev")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacyYAML := `
version: 1
mode: balanced
gates:
  pre_flight:
    design_pattern_smell: warn
  in_flight:
    timer_leak_in_loop: warn
    idiomatic_language_tips: advisory
  post_flight:
    sql_schema_drift: audit_required
    perf_bench_regression: off
    go_mutex_copy: block
`
	if err := os.WriteFile(filepath.Join(projDir, "policy.yaml"), []byte(legacyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	eff, _, err := LoadEffective(repo)
	if err != nil {
		t.Fatalf("legacy warn policy.yaml failed LoadEffective: %v", err)
	}
	if got := eff.SeverityFor(StagePreFlight, RuleDesignPatternSmell, SeverityAdvisory); got != SeverityAuditRequired {
		t.Fatalf("expected legacy warn mapped to audit_required in PreFlight, got %s", got)
	}
	if got := eff.SeverityFor(StageInFlight, RuleTimerLeakInLoop, SeverityAdvisory); got != SeverityAuditRequired {
		t.Fatalf("expected legacy warn mapped to audit_required in InFlight, got %s", got)
	}
	if got := eff.SeverityFor(StagePostFlight, RuleSQLSchemaDrift, SeverityAdvisory); got != SeverityAuditRequired {
		t.Fatalf("expected explicit audit_required preserved, got %s", got)
	}
	if got := eff.SeverityFor(StagePostFlight, RulePerfBenchRegression, SeverityBlock); got != SeverityOff {
		t.Fatalf("expected off preserved, got %s", got)
	}
	if got := eff.SeverityFor(StageInFlight, RuleIdiomaticLanguageTips, SeverityBlock); got != SeverityAdvisory {
		t.Fatalf("expected advisory preserved, got %s", got)
	}
	if got := eff.SeverityFor(StagePostFlight, RuleGoMutexCopy, SeverityAdvisory); got != SeverityBlock {
		t.Fatalf("expected block preserved, got %s", got)
	}

	// Verify CI auto-strict defaults to true and responds to CI/GITHUB_ACTIONS/GITLAB_CI.
	if !eff.CI.StrictRequired {
		t.Fatal("expected default ci.strict_required=true")
	}
	t.Setenv("CI", "")
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GITLAB_CI", "")
	if eff.EffectiveStrict(false) {
		t.Fatal("expected EffectiveStrict=false when non-CI and balanced")
	}
	t.Setenv("CI", "true")
	if !eff.EffectiveStrict(false) {
		t.Fatal("expected EffectiveStrict=true when CI=true and ci.strict_required=true")
	}
	eff.CI.StrictRequired = false
	if eff.EffectiveStrict(false) {
		t.Fatal("expected EffectiveStrict=false when ci.strict_required=false")
	}

	// Verify both `yct:allow` and `yct-dev:allow` parse cleanly.
	a1, ok1 := ParseInlineAllow(`// yct:allow sql_string_concat_risk reason=static_migration_tool`)
	if !ok1 || a1.RuleID != RuleSQLStringConcatRisk || a1.Reason != "static_migration_tool" {
		t.Fatalf("expected yct:allow parsed cleanly, got ok=%v allow=%+v", ok1, a1)
	}
	a2, ok2 := ParseInlineAllow(`// yct:allow go_mutex_copy reason="intentional test helper"`)
	if !ok2 || a2.RuleID != RuleGoMutexCopy || a2.Reason != "intentional test helper" {
		t.Fatalf("expected quoted yct:allow parsed cleanly, got ok=%v allow=%+v", ok2, a2)
	}
}
