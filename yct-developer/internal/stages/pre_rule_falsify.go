package stages

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
)

func containsCriticalDomainPlan(plan PlanInput, migSnippets []string, rt policy.RuntimeConfig) bool {
	text := strings.ToLower(plan.Title + " " + plan.Summary + " " + strings.Join(plan.Keywords, " ") +
		" " + strings.Join(plan.TargetFiles, " ") + " " + strings.Join(migSnippets, " "))
	if containsAnySlice(text, rt.EffectiveDomainVocab()) || containsAnySlice(text, rt.EffectiveGuardKeys()) {
		return true
	}
	return containsAny(text, "payment", "settlement", "idempoten", "reversal", "lease", "hmac", "webhook", "outbox", "结算", "幂等", "事务", "状态机")
}

var validResolutionTestNameRe = regexp.MustCompile(`^(([A-Za-z0-9_./-]+#)?(Test[A-Z0-9_][A-Za-z0-9_/-]*|Benchmark[A-Z0-9_][A-Za-z0-9_/-]*|test_[A-Za-z0-9_]+)|[A-Za-z0-9_./-]+\.(test|spec)\.[jt]sx?)$`)

func isValidResolutionTestName(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || isPlaceholderText(s) || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	return validResolutionTestNameRe.MatchString(s)
}

func ruleTouchesActiveTags(ruleTags []string, active map[string]struct{}) bool {
	if len(ruleTags) == 0 || len(active) == 0 {
		return false
	}
	activeSlice := make([]string, 0, len(active))
	for k := range active {
		activeSlice = append(activeSlice, k)
	}
	expandedActive := retrieval.ExpandTags(activeSlice)
	expandedRule := retrieval.ExpandTags(ruleTags)
	for rt := range expandedRule {
		if _, ok := expandedActive[rt]; ok {
			return true
		}
	}
	return false
}

func planMentionsTermAffirmative(text string, terms ...string) bool {
	low := strings.ToLower(text)
	toks := splitTokenSet(low)
	for _, term := range terms {
		if !toks[term] {
			continue
		}
		if strings.Contains(low, "no "+term) || strings.Contains(low, "without "+term) ||
			strings.Contains(low, "non-"+term) || strings.Contains(low, "forbid "+term) ||
			strings.Contains(low, "avoid "+term) {
			continue
		}
		return true
	}
	return false
}

func planTouchesDeclaredInterface(plan PlanInput, ev preTargetEvidence) bool {
	if plan.LSPInterfaceChange || ev.hasSignal("codegraph_iface") {
		return true
	}
	for _, tf := range plan.TargetFiles {
		if strings.Contains(filepath.ToSlash(tf), "/ports/") {
			return true
		}
	}
	if !ev.hasSignal("declared_iface") {
		return false
	}
	if len(plan.TargetSymbols) == 0 {
		return true
	}
	for _, rawSym := range plan.TargetSymbols {
		sym := normalizeTargetSym(rawSym)
		if ev.DeclaredIfaces[sym] {
			return true
		}
		if dot := strings.LastIndex(sym, "."); dot > 0 && ev.DeclaredIfaces[strings.TrimPrefix(sym[:dot], "*")] {
			return true
		}
	}
	return false
}

type ruleLangSpec struct {
	ruleLangs []string
	prefixes  []string
	targetKey string
}

var ruleLangSpecs = []ruleLangSpec{
	{ruleLangs: []string{"typescript", "ts"}, prefixes: []string{"ts_", "typescript_"}, targetKey: "ts"},
	{ruleLangs: []string{"go"}, prefixes: []string{"go_"}, targetKey: "go"},
	{ruleLangs: []string{"python", "py"}, prefixes: []string{"py_", "python_"}, targetKey: "py"},
	{ruleLangs: []string{"java"}, prefixes: []string{"java_"}, targetKey: "java"},
}

func ruleLangMismatchesTargets(ruleID string, rule retrieval.RuleItem, hasRule bool, ev preTargetEvidence) bool {
	if len(ev.TargetLangs) == 0 {
		return false
	}
	lowID := strings.ToLower(strings.TrimSpace(ruleID))
	ruleLang := ""
	if hasRule {
		ruleLang = strings.ToLower(strings.TrimSpace(rule.Language))
	}
	for _, spec := range ruleLangSpecs {
		matched := slicesContains(spec.ruleLangs, ruleLang)
		for _, pfx := range spec.prefixes {
			if strings.HasPrefix(lowID, pfx) {
				matched = true
				break
			}
		}
		if matched {
			return !ev.hasLang(spec.targetKey)
		}
	}
	return false
}

func slicesContains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

type naFalsifyInput struct {
	ruleID      string
	reason      string
	plan        PlanInput
	retrieved   []retrieval.RuleItem
	migSnippets []string
	rt          policy.RuntimeConfig
	ev          preTargetEvidence
}

type naFalsifyContext struct {
	ruleID            string
	reason            string
	plan              PlanInput
	ev                preTargetEvidence
	planNarrative     string
	migTokens         map[string]bool
	hasMigGuardToken  bool
	planMentionsWrite bool
	planReadOnly      bool
}

type naFalsifyProbe struct {
	tokens []string
	check  func(ctx naFalsifyContext) string
}

var naFalsifyProbes = []naFalsifyProbe{
	{
		tokens: []string{"mutex", "mutex_lock", "mutex_with_blocking_io", "go_mutex_copy", "io_inside_lock", "lock_without_defer_unlock"},
		check: func(c naFalsifyContext) string {
			if c.ev.hasSignal("mutex") || planMentionsTermAffirmative(c.planNarrative, "mutex", "rwmutex") {
				return fmt.Sprintf("target files/plan contain active mutex signals for %q (reason %q)", c.ruleID, strings.TrimSpace(c.reason))
			}
			return ""
		},
	},
	{
		tokens: []string{"sql_tx", "tx", "transaction", "rollback", "receipt", "idempotent", "idempotency", "sql_tx_missing_rollback", "tx_rollback_ctx_canceled", "on_conflict_rows_affected"},
		check: func(c naFalsifyContext) string {
			if c.ev.hasSignal("sql_tx") || c.planMentionsWrite || (c.hasMigGuardToken && !c.planReadOnly) {
				return fmt.Sprintf("target files/plan contain write-transaction signals for %q (reason %q)", c.ruleID, strings.TrimSpace(c.reason))
			}
			return ""
		},
	},
	{
		tokens: []string{"unbounded_select", "sql_query_in_loop", "sql_string_concat_risk", "n_plus_one"},
		check: func(c naFalsifyContext) string {
			if c.ev.hasSignal("sql_read") || c.ev.hasSignal("sql_tx") || c.ev.hasLang("sql") {
				return fmt.Sprintf("target files contain active SQL query signals for %q (reason %q)", c.ruleID, strings.TrimSpace(c.reason))
			}
			return ""
		},
	},
	{
		tokens: []string{"interface", "lsp", "design_interface", "large_interface_isp", "lsp_contract_risk", "return_interface_smell"},
		check: func(c naFalsifyContext) string {
			if planTouchesDeclaredInterface(c.plan, c.ev) {
				return fmt.Sprintf("target files/plan modify interface or /ports/ contract for %q (reason %q)", c.ruleID, strings.TrimSpace(c.reason))
			}
			return ""
		},
	},
	{
		tokens: []string{"goroutine", "goroutine_concurrency", "goroutine_lifecycle_leak"},
		check: func(c naFalsifyContext) string {
			if c.ev.hasSignal("goroutine") || planMentionsTermAffirmative(c.planNarrative, "goroutine") {
				return fmt.Sprintf("target files/plan contain goroutine signals for %q (reason %q)", c.ruleID, strings.TrimSpace(c.reason))
			}
			return ""
		},
	},
	{
		tokens: []string{"defer_in_loop", "defer_in_loop_leak"},
		check: func(c naFalsifyContext) string {
			if c.ev.hasSignal("defer_in_loop") {
				return fmt.Sprintf("target AST contains defer inside loop for %q (reason %q)", c.ruleID, strings.TrimSpace(c.reason))
			}
			return ""
		},
	},
	{
		tokens: []string{"float_money", "decimal_precision", "float_for_money_risk"},
		check: func(c naFalsifyContext) string {
			if c.ev.hasSignal("float_money") || (containsWholeToken(c.migTokens, "numeric", "decimal") && containsWholeToken(c.migTokens, "balance", "price", "amount")) {
				return fmt.Sprintf("target AST/migrations contain monetary precision signals for %q (reason %q)", c.ruleID, strings.TrimSpace(c.reason))
			}
			return ""
		},
	},
	{
		tokens: []string{"http_client", "http_client_no_timeout", "unclosed_http_body"},
		check: func(c naFalsifyContext) string {
			if c.ev.hasSignal("http_client") {
				return fmt.Sprintf("target AST contains active HTTP client signals for %q (reason %q)", c.ruleID, strings.TrimSpace(c.reason))
			}
			return ""
		},
	},
	{
		tokens: []string{"weak_crypto", "weak_crypto_rand", "hardcoded_fallback_secret", "crypto_security"},
		check: func(c naFalsifyContext) string {
			if c.ev.hasSignal("weak_crypto") {
				return fmt.Sprintf("target AST contains active crypto/secret signals for %q (reason %q)", c.ruleID, strings.TrimSpace(c.reason))
			}
			return ""
		},
	},
	{
		tokens: []string{"dependency_layer_risk", "layer_handler"},
		check: func(c naFalsifyContext) string {
			if c.ev.hasSignal("layer_violation") {
				return fmt.Sprintf("target AST contains active layer violation signals for %q (reason %q)", c.ruleID, strings.TrimSpace(c.reason))
			}
			return ""
		},
	},
}

func hasMigrationGuardToken(migTokens map[string]bool, rt policy.RuntimeConfig) bool {
	if containsWholeToken(migTokens, "op_receipt", "op_receipts", "idempotency_key", "idempotency") {
		return true
	}
	for _, gk := range rt.EffectiveGuardKeys() {
		if lowGK := strings.ToLower(strings.TrimSpace(gk)); lowGK != "" && migTokens[lowGK] {
			return true
		}
	}
	return false
}

func findRetrievedRuleTokens(ruleID string, retrieved []retrieval.RuleItem) (retrieval.RuleItem, bool, map[string]bool) {
	var matched retrieval.RuleItem
	hasMatched := false
	tokBuf := strings.Builder{}
	tokBuf.WriteString(ruleID)
	for _, r := range retrieved {
		if strings.EqualFold(r.ID, ruleID) {
			matched = r
			hasMatched = true
			for _, t := range r.Tags {
				tokBuf.WriteByte(' ')
				tokBuf.WriteString(t)
			}
			break
		}
	}
	return matched, hasMatched, splitTokenSet(tokBuf.String())
}

func falsifyNAResolution(in naFalsifyInput) string {
	matchedRule, hasMatched, idTokens := findRetrievedRuleTokens(in.ruleID, in.retrieved)
	if ruleLangMismatchesTargets(in.ruleID, matchedRule, hasMatched, in.ev) {
		return ""
	}
	planNarrative := in.plan.Title + " " + in.plan.Summary + " " + in.plan.FlowOutline + " " + in.plan.ConcurrencyNotes
	migTokens := splitTokenSet(strings.Join(in.migSnippets, " "))
	reasonAndPlan := strings.ToLower(in.reason + " " + planNarrative)
	ctx := naFalsifyContext{
		ruleID:            in.ruleID,
		reason:            in.reason,
		plan:              in.plan,
		ev:                in.ev,
		planNarrative:     planNarrative,
		migTokens:         migTokens,
		hasMigGuardToken:  hasMigrationGuardToken(migTokens, in.rt),
		planMentionsWrite: planMentionsTermAffirmative(planNarrative, "tx", "transaction", "rollback", "commit", "insert", "update", "delete", "upsert") || containsAny(planNarrative, "事务", "写入", "回滚", "幂等"),
		planReadOnly:      strings.Contains(reasonAndPlan, "read-only") || strings.Contains(reasonAndPlan, "read only") || containsAny(reasonAndPlan, "只读"),
	}
	for _, probe := range naFalsifyProbes {
		if containsWholeToken(idTokens, probe.tokens...) {
			return probe.check(ctx)
		}
	}
	return ""
}
