package policy

import (
	"errors"
	"fmt"
	"strings"
)

var severityRanks = map[Severity]int{
	SeverityBlock:         4,
	SeverityAuditRequired: 3,
	SeverityAdvisory:      2,
	SeverityOff:           1,
}

func severityRank(s Severity) int {
	return severityRanks[s.Canonical()]
}

var fallbackSeverityByRule = map[string]Severity{
	RuleParseOrIOError:    SeverityBlock,
	RuleGitScopeError:     SeverityBlock,
	RuleBuildAndVet:       SeverityBlock,
	RuleAffectedUnitTests: SeverityBlock,
	RuleMultiLangSecurity: SeverityBlock,
	RulePriorArtCheck:     SeverityAuditRequired,
	RulePlanCompleteness:  SeverityAuditRequired,
	RuleLSPContractRisk:   SeverityAuditRequired,
	RuleOutboxTopicWiring:          SeverityAuditRequired,
	RuleSQLSchemaDrift:             SeverityAuditRequired,
	RuleSQLRepeatableReadStaleLock: SeverityAuditRequired,
	RuleDecimalSQLDoubleRounding:   SeverityAuditRequired,
}

func ruleFallbackSeverity(ruleID string) Severity {
	if sev, ok := fallbackSeverityByRule[ruleID]; ok {
		return sev
	}
	return SeverityAdvisory
}

// Validate enforces structural and safety invariants, including Top-K <= 16.
func (p *Policy) Validate() error {
	if p.Version <= 0 {
		return errors.New("policy version must be >= 1")
	}
	if !p.Mode.Valid() {
		return fmt.Errorf("invalid policy mode %q (want strict|balanced|fast)", p.Mode)
	}
	if err := validateRetrievalConfig(p.Retrieval); err != nil {
		return err
	}
	if err := validateRuntimeConfig(p.Runtime); err != nil {
		return err
	}
	if err := validateExecutionLimits(p.ExecutionLimits); err != nil {
		return err
	}
	return validateGatesConfig(p.Gates)
}

func validateRetrievalConfig(r RetrievalConfig) error {
	if r.MaxTopK <= 0 || r.MaxTopK > HardMaxTopK {
		return fmt.Errorf("retrieval.max_top_k must be in [1, %d], got %d", HardMaxTopK, r.MaxTopK)
	}
	if r.TopK <= 0 || r.TopK > r.MaxTopK {
		return fmt.Errorf("retrieval.top_k (%d) must be in [1, %d]", r.TopK, r.MaxTopK)
	}
	if r.CandidatePoolK < r.TopK {
		return fmt.Errorf("retrieval.candidate_pool_k (%d) must be >= retrieval.top_k (%d)", r.CandidatePoolK, r.TopK)
	}
	return nil
}

func validateRuntimeConfig(rt RuntimeConfig) error {
	if rt.ScopeDriftExtraMax < 0 {
		return errors.New("runtime.scope_drift_extra_files cannot be negative")
	}
	if err := validateStopConfig(rt); err != nil {
		return err
	}
	if err := validateRuntimeThresholds(rt); err != nil {
		return err
	}
	return validateReviewerPolicyConfig(rt)
}

func validateStopConfig(rt RuntimeConfig) error {
	if sm := strings.ToLower(strings.TrimSpace(rt.StopMode)); sm != "" && sm != "advisory" && sm != "enforce" {
		return fmt.Errorf("invalid runtime.stop_mode %q (want advisory|enforce)", rt.StopMode)
	}
	if rt.MaxStopContinuations < 0 || rt.MaxStopContinuations > 20 {
		return fmt.Errorf("runtime.max_stop_continuations must be in [0, 20], got %d", rt.MaxStopContinuations)
	}
	return nil
}

func validateRuntimeThresholds(rt RuntimeConfig) error {
	if rt.MaxFuncLines <= 0 || rt.MaxNestingDepth <= 0 || rt.MaxStructFields <= 0 ||
		rt.MaxTypeMethods <= 0 || rt.MaxFuncParams <= 0 || rt.FanInWarnThreshold <= 0 {
		return errors.New("runtime structural thresholds and fan_in_warn_threshold must be > 0")
	}
	return nil
}

func validateReviewerPolicyConfig(rt RuntimeConfig) error {
	if rf := strings.ToLower(strings.TrimSpace(rt.ReviewerFailMode)); rf != "" && rf != "block" && rf != "warn" && rf != "audit_required" {
		return fmt.Errorf("invalid runtime.reviewer_fail_mode %q (want block|audit_required|warn)", rt.ReviewerFailMode)
	}
	if cf := strings.ToLower(strings.TrimSpace(rt.ConfidenceFloor)); cf != "" && cf != "low" && cf != "medium" && cf != "high" {
		return fmt.Errorf("invalid runtime.confidence_floor %q (want low|medium|high)", rt.ConfidenceFloor)
	}
	return nil
}

func validateExecutionLimits(lim ExecutionLimits) error {
	if lim.MaxParallelJobs <= 0 {
		return errors.New("execution_limits.max_parallel_jobs must be > 0")
	}
	if lim.StepTimeoutS < 0 {
		return errors.New("execution_limits.step_timeout_s cannot be negative")
	}
	if err := validateGoExecutionLimit(lim.LanguageLimit("go")); err != nil {
		return err
	}
	for lang, l := range lim.Languages {
		if l.Enabled && (l.Jobs < 0 || l.MaxWorkers < 0 || l.MaxHeapMB < 0) {
			return fmt.Errorf("execution_limits.languages.%s cannot have negative limits", lang)
		}
	}
	return nil
}

func validateGoExecutionLimit(goLim LanguageExecutionLimit) error {
	if goLim.Enabled && (goLim.MaxProcs <= 0 || goLim.BuildParallel <= 0 || goLim.TestCPU <= 0) {
		return errors.New("execution_limits.languages.go max_procs/build_parallel/test_cpu must be > 0")
	}
	return nil
}

func validateGatesConfig(g GatesConfig) error {
	known := KnownRuleIDs()
	for _, stage := range []struct {
		name  Stage
		rules map[string]Severity
	}{
		{StagePreFlight, g.PreFlight},
		{StageInFlight, g.InFlight},
		{StagePostFlight, g.PostFlight},
	} {
		for id, sev := range stage.rules {
			if !sev.Valid() {
				return fmt.Errorf("invalid severity %q for %s.%s", sev, stage.name, id)
			}
			if !known[id] && !strings.HasPrefix(id, "custom_") {
				return fmt.Errorf("unknown gate rule_id %q in %s (prefix custom_ for user-defined rules)", id, stage.name)
			}
		}
	}
	return nil
}
