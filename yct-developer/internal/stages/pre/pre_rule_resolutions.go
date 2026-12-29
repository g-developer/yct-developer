package pre

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"fmt"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/retrieval"
)

type PreTargetEvidence struct {
	TargetLangs    map[string]bool
	Signals        map[string]bool
	DeclaredIfaces map[string]bool
}

var preTargetExtLangs = map[string]string{
	".go":   "go",
	".ts":   "ts",
	".tsx":  "ts",
	".js":   "js",
	".jsx":  "js",
	".mjs":  "js",
	".cjs":  "js",
	".py":   "py",
	".java": "java",
	".sql":  "sql",
}

func newPreTargetEvidence() PreTargetEvidence {
	return PreTargetEvidence{
		TargetLangs:    make(map[string]bool),
		Signals:        make(map[string]bool),
		DeclaredIfaces: make(map[string]bool),
	}
}

func (e *PreTargetEvidence) setLang(lang string) {
	if e.TargetLangs == nil {
		e.TargetLangs = make(map[string]bool)
	}
	e.TargetLangs[lang] = true
}

func (e PreTargetEvidence) hasLang(lang string) bool {
	return e.TargetLangs != nil && e.TargetLangs[lang]
}

func (e *PreTargetEvidence) setSignal(sig string) {
	if e.Signals == nil {
		e.Signals = make(map[string]bool)
	}
	e.Signals[sig] = true
}

func (e PreTargetEvidence) hasSignal(sig string) bool {
	return e.Signals != nil && e.Signals[sig]
}

func (e *PreTargetEvidence) recordGoSignals(fa analyzer.FileAnalysis) {
	flags := []struct {
		on  bool
		sig string
	}{
		{fa.HasMutex, "mutex"},
		{fa.HasSQLTx, "sql_tx"},
		{fa.HasSQLRead, "sql_read"},
		{fa.HasGoroutine, "goroutine"},
		{fa.HasDeferInLoop, "defer_in_loop"},
		{fa.HasHTTPClient, "http_client"},
		{fa.HasFloatMoney, "float_money"},
		{fa.HasWeakCrypto, "weak_crypto"},
		{fa.HasLayerViolation, "layer_violation"},
	}
	for _, f := range flags {
		if f.on {
			e.setSignal(f.sig)
		}
	}
}

type preRuleResolutionInput struct {
	rep                   *contracts.GateReport
	pol                   policy.Policy
	plan                  contracts.PlanInput
	opts                  contracts.PreOptions
	tagSet                map[string]struct{}
	migSnippets           []string
	targetDeclaredSymbols map[string]bool
	hasParsedGoTarget     bool
	ev                    PreTargetEvidence
}

type resolutionValidationCtx struct {
	in             preRuleResolutionInput
	retrievedRules []retrieval.RuleItem
	retrievedByID  map[string]retrieval.RuleItem
	knownGateRules map[string]bool
	sessionSeenIDs map[string]bool
	planTargetSyms map[string]bool
	migLower       string
	strictBlock    bool
	isCritical     bool
	hadErr         bool
	hadBlock       bool
}

func collectRetrievedRulePool(rep *contracts.GateReport) ([]retrieval.RuleItem, map[string]retrieval.RuleItem) {
	retrievedRules := append([]retrieval.RuleItem(nil), rep.Retrieval.Rules...)
	if len(rep.Retrieval.PreviouslySeen) > 0 {
		retrievedRules = append(retrievedRules, rep.Retrieval.PreviouslySeen...)
	}
	if len(rep.Retrieval.ApplicableConstraints) > 0 {
		retrievedRules = append(append([]retrieval.RuleItem(nil), rep.Retrieval.ApplicableConstraints...), retrievedRules...)
	} else if len(rep.Retrieval.CoreRules) > 0 {
		retrievedRules = append(append([]retrieval.RuleItem(nil), rep.Retrieval.CoreRules...), retrievedRules...)
	}
	retrievedByID := make(map[string]retrieval.RuleItem, len(retrievedRules))
	for _, r := range retrievedRules {
		if _, exists := retrievedByID[r.ID]; !exists {
			retrievedByID[r.ID] = r
		}
	}
	return retrievedRules, retrievedByID
}

func buildPlanTargetSymbolSet(targetSymbols []string) map[string]bool {
	out := make(map[string]bool, len(targetSymbols)*2)
	for _, rawS := range targetSymbols {
		s := contracts.NormalizeTargetSym(rawS)
		if s == "" {
			continue
		}
		out[s] = true
		if idx := strings.LastIndex(s, "."); idx >= 0 {
			out[s[idx+1:]] = true
		}
	}
	return out
}

func (c *resolutionValidationCtx) targetSymResolves(rawSym string) bool {
	sym := contracts.NormalizeTargetSym(rawSym)
	if sym == "" || isPlaceholderText(sym) {
		return false
	}
	if c.in.targetDeclaredSymbols[sym] || c.planTargetSyms[sym] {
		return true
	}
	if dot := strings.LastIndex(sym, "."); dot > 0 {
		recv := strings.TrimPrefix(sym[:dot], "*")
		method := sym[dot+1:]
		if method != "" && (c.in.targetDeclaredSymbols[recv] || c.planTargetSyms[recv]) {
			return true
		}
	}
	return c.migLower != "" && strings.Contains(c.migLower, strings.ToLower(sym))
}

func (c *resolutionValidationCtx) emitResolutionDefect(symbol, msg string, forceBlock bool) {
	c.hadErr = true
	if c.strictBlock || forceBlock {
		c.hadBlock = true
	}
	sev := policy.Severity("")
	mode := contracts.ForceBlockMode(c.in.opts.RequireResolutions)
	if forceBlock {
		sev = policy.SeverityBlock
		mode = contracts.SeverityForceBlock
	}
	contracts.AppendIssue(c.in.rep, c.in.pol, contracts.Issue{
		RuleID:       policy.RulePreRuleResolutionMissing,
		Stage:        policy.StagePreFlight,
		Severity:     sev,
		SeverityMode: mode,
		Symbol:       symbol,
		Message:      msg,
	})
}

func (c *resolutionValidationCtx) validateCustomRuleMembership(id string, rr contracts.RuleResolution) {
	inv := strings.TrimSpace(rr.Invariant)
	missingSym := strings.TrimSpace(rr.TargetSymbol) == "" || (c.in.hasParsedGoTarget && !c.targetSymResolves(rr.TargetSymbol))
	if missingSym || len([]rune(inv)) < 12 || isPlaceholderText(inv) {
		c.emitResolutionDefect(rr.TargetSymbol, fmt.Sprintf("custom rule_resolution %q is neither defined in .yct-dev rules nor grounded with a valid target_symbol + invariant", id), false)
	}
}

func (c *resolutionValidationCtx) validateRuleIDMembership(id string, rr contracts.RuleResolution) {
	retrievedRule, inRetrieved := c.retrievedByID[id]
	inSessionSeen := c.sessionSeenIDs != nil && c.sessionSeenIDs[id]
	isLocalCustom := strings.HasPrefix(id, "custom_") && inRetrieved && (retrievedRule.Source == "local-md" || retrievedRule.Source == "local-json")
	if inRetrieved || inSessionSeen || c.knownGateRules[id] || isLocalCustom {
		return
	}
	if strings.HasPrefix(id, "custom_") {
		c.validateCustomRuleMembership(id, rr)
		return
	}
	c.emitResolutionDefect(rr.TargetSymbol, fmt.Sprintf("rule_resolution %q does not match any retrieved or canonical rule_id", id), false)
}

func (c *resolutionValidationCtx) validateAdoptOrAdapt(id, st string, rr contracts.RuleResolution) {
	inv := strings.TrimSpace(rr.Invariant)
	if inv == "" || len([]rune(inv)) < 6 || isPlaceholderText(inv) {
		c.emitResolutionDefect(rr.TargetSymbol, fmt.Sprintf("rule_resolution %q (%s) must state an enforceable invariant", id, st), false)
	}
	ts := strings.TrimSpace(rr.TargetSymbol)
	if ts != "" && c.in.hasParsedGoTarget && !c.targetSymResolves(ts) {
		c.emitResolutionDefect(ts, fmt.Sprintf("rule_resolution %q references target_symbol %q not found in existing target Go declarations or plan target_symbols", id, ts), false)
	}
	c.validateResolutionTestName(id, st, ts, strings.TrimSpace(rr.TestName))
}

func (c *resolutionValidationCtx) validateResolutionTestName(id, st, ts, tn string) {
	needTest := c.in.opts.RequireResolutions || c.in.pol.Mode == policy.ModeStrict
	if (tn != "" && !isValidResolutionTestName(tn)) || (needTest && tn == "") {
		c.emitResolutionDefect(ts, fmt.Sprintf("rule_resolution %q (%s) must bind a valid verifiable test_name (e.g. TestFoo or pkg#TestFoo)", id, st), false)
	}
}

func (c *resolutionValidationCtx) validateNAResolution(id string, rr contracts.RuleResolution) {
	conflict := FalsifyNAResolution(NAFalsifyInput{
		RuleID:      id,
		Reason:      rr.Reason,
		Plan:        c.in.plan,
		Retrieved:   c.retrievedRules,
		MigSnippets: c.in.migSnippets,
		Rt:          c.in.pol.Runtime,
		Ev:          c.in.ev,
	})
	if conflict != "" {
		c.emitResolutionDefect(rr.TargetSymbol, fmt.Sprintf("rule_resolution %q marked 'na' contradicts observed evidence: %s", id, conflict), true)
		return
	}
	if strings.TrimSpace(rr.Reason) == "" || isPlaceholderText(rr.Reason) {
		c.emitResolutionDefect(rr.TargetSymbol, fmt.Sprintf("rule_resolution %q marked 'na' requires explicit justification reason", id), false)
	}
}

func (c *resolutionValidationCtx) validateSingleResolution(rr contracts.RuleResolution, resolvedIDs map[string]bool) {
	id := strings.TrimSpace(rr.RuleID)
	if id == "" {
		c.emitResolutionDefect(rr.TargetSymbol, "rule_resolution entry has empty rule_id; must reference a retrieved or known rule_id", false)
		return
	}
	c.validateRuleIDMembership(id, rr)
	resolvedIDs[id] = true
	st := strings.ToLower(strings.TrimSpace(rr.Status))
	switch st {
	case "adopt", "adapt":
		c.validateAdoptOrAdapt(id, st, rr)
	case "na":
		c.validateNAResolution(id, rr)
	default:
		c.emitResolutionDefect(rr.TargetSymbol, fmt.Sprintf("rule_resolution %q has invalid status %q (want adopt|adapt|na)", id, rr.Status), false)
	}
}

func (c *resolutionValidationCtx) checkMissingCoreResolutions(resolvedIDs map[string]bool) {
	if !c.isCritical {
		return
	}
	mandatoryPool := c.in.rep.Retrieval.ApplicableConstraints
	if len(mandatoryPool) == 0 {
		mandatoryPool = c.in.rep.Retrieval.CoreRules
	}
	if len(mandatoryPool) == 0 {
		mandatoryPool = c.in.rep.Retrieval.Rules
	}
	checkedCore := make(map[string]bool, len(mandatoryPool))
	for _, r := range mandatoryPool {
		if checkedCore[r.ID] {
			continue
		}
		checkedCore[r.ID] = true
		if r.Tier == "core" && ruleTouchesActiveTags(r.Tags, c.in.tagSet) && !resolvedIDs[r.ID] {
			c.emitResolutionDefect("", "retrieved core constraint "+r.ID+" matching active tags is missing from plan rule_resolutions", false)
		}
	}
}

func filterMissingRuleIDs(rules []retrieval.RuleItem, limit int, match func(retrieval.RuleItem) bool) []string {
	var out []string
	seen := make(map[string]bool)
	for _, r := range rules {
		if r.ID == "" || seen[r.ID] || !match(r) {
			continue
		}
		seen[r.ID] = true
		out = append(out, r.ID)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func collectMissingFallbackRuleIDs(retrievedRules []retrieval.RuleItem, tagSet map[string]struct{}) []string {
	if ids := filterMissingRuleIDs(retrievedRules, 6, func(r retrieval.RuleItem) bool {
		return r.Tier == "core" && ruleTouchesActiveTags(r.Tags, tagSet)
	}); len(ids) > 0 {
		return ids
	}
	if ids := filterMissingRuleIDs(retrievedRules, 5, func(r retrieval.RuleItem) bool {
		return r.Source == "builtin" || strings.EqualFold(r.Tier, "core")
	}); len(ids) > 0 {
		return ids
	}
	return filterMissingRuleIDs(retrievedRules, 5, func(retrieval.RuleItem) bool { return true })
}

func validateDeclaredRuleResolutions(in preRuleResolutionInput, retrievedRules []retrieval.RuleItem, retrievedByID map[string]retrieval.RuleItem, isCritical bool) {
	ctx := &resolutionValidationCtx{
		in: in, retrievedRules: retrievedRules, retrievedByID: retrievedByID,
		knownGateRules: policy.KnownRuleIDs(), sessionSeenIDs: in.rep.Retrieval.SeenIDs,
		planTargetSyms: buildPlanTargetSymbolSet(in.plan.TargetSymbols),
		migLower:       strings.ToLower(strings.Join(in.migSnippets, "\n")),
		strictBlock:    in.opts.RequireResolutions || in.pol.Mode == policy.ModeStrict, isCritical: isCritical,
	}
	resolvedIDs := make(map[string]bool, len(in.plan.RuleResolutions))
	for _, rr := range in.plan.RuleResolutions {
		ctx.validateSingleResolution(rr, resolvedIDs)
	}
	ctx.checkMissingCoreResolutions(resolvedIDs)
	status := "pass"
	detail := fmt.Sprintf("validated %d declared rule_resolutions", len(in.plan.RuleResolutions))
	if ctx.hadBlock {
		status = "block"
		detail = fmt.Sprintf("validated %d declared rule_resolutions with blocking defects", len(in.plan.RuleResolutions))
	} else if ctx.hadErr {
		status = "warn"
		detail = fmt.Sprintf("validated %d declared rule_resolutions with defects", len(in.plan.RuleResolutions))
	}
	contracts.SetCheck(in.rep, "rule_resolutions", status, detail)
}

func enforcePreRuleResolutions(in preRuleResolutionInput) {
	retrievedRules, retrievedByID := collectRetrievedRulePool(in.rep)
	isCritical := in.pol.Mode == policy.ModeStrict || in.opts.Review || in.opts.RequireResolutions ||
		(len(in.plan.TargetFiles) >= 2 && containsCriticalDomainPlan(in.plan, in.migSnippets, in.pol.Runtime))

	if len(in.plan.RuleResolutions) > 0 {
		validateDeclaredRuleResolutions(in, retrievedRules, retrievedByID, isCritical)
		return
	}
	if !isCritical {
		contracts.SetCheck(in.rep, "rule_resolutions", "advisory", "0 declared (mandatory in strict mode, --review, or critical multi-file plans)")
		return
	}
	missingIDs := collectMissingFallbackRuleIDs(retrievedRules, in.tagSet)
	status := "warn"
	if in.opts.RequireResolutions || in.pol.Mode == policy.ModeStrict {
		status = "block"
	}
	contracts.SetCheck(in.rep, "rule_resolutions", status, fmt.Sprintf("missing %d required rule_resolutions", len(missingIDs)))
	contracts.AppendIssue(in.rep, in.pol, contracts.Issue{
		RuleID: policy.RulePreRuleResolutionMissing, Stage: policy.StagePreFlight,
		SeverityMode: contracts.ForceBlockMode(in.opts.RequireResolutions),
		Message:      fmt.Sprintf("plan must declare rule_resolutions (adopt|adapt|na + invariant) for all %d required rule(s): [%s]", len(missingIDs), strings.Join(missingIDs, ", ")),
	})
}
