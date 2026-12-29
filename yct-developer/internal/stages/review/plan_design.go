// Package review performs Pre-Flight plan design rule evaluation and adversarial red-team review.
package review

import (
	"os"
	"path/filepath"
	"runtime"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
)

var planDesignRegexCache sync.Map

func compiledPlanRegex(pattern string) *regexp.Regexp {
	if v, ok := planDesignRegexCache.Load(pattern); ok {
		if re, valid := v.(*regexp.Regexp); valid {
			return re
		}
	}
	re := regexp.MustCompile(pattern)
	actual, _ := planDesignRegexCache.LoadOrStore(pattern, re)
	if cached, valid := actual.(*regexp.Regexp); valid {
		return cached
	}
	return re
}

var planDesignRulesJSON []byte

// SetPlanDesignRulesJSON injects embedded plan_design_rules.json bytes from the root stages package.
func SetPlanDesignRulesJSON(raw []byte) {
	if len(raw) > 0 {
		planDesignRulesJSON = append([]byte(nil), raw...)
	}
}

func loadPlanDesignRulesBytes() []byte {
	if len(planDesignRulesJSON) > 0 {
		return planDesignRulesJSON
	}
	if _, file, _, ok := runtime.Caller(0); ok {
		if raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "plan_design_rules.json")); err == nil && len(raw) > 0 {
			return raw
		}
	}
	return nil
}

type planDesignRule struct {
	ID                string   `json:"id"`
	Ref               string   `json:"ref"`
	All               []string `json:"all"`
	Unless            string   `json:"unless"`
	Scope             string   `json:"scope"`
	ScopeAll          []string `json:"scope_all"`
	ScopeIgnore       string   `json:"scope_ignore"`
	ScopeKeep         string   `json:"scope_keep"`
	ScopeNegation     string   `json:"scope_negation"`
	When              string   `json:"when"`
	After             string   `json:"after"`
	Exclude           string   `json:"exclude"`
	IdentifierPattern string   `json:"identifier_pattern"`
	Required          []string `json:"required"`
	Bad               string   `json:"bad"`
	BadRaw            string   `json:"bad_raw"`
	Detail            string   `json:"detail"`
	Action            string   `json:"action"`
}



type planDesignSpecData struct {
	Negation               string           `json:"negation"`
	SentenceBoundary       string           `json:"sentence_boundary"`
	ClauseBoundary         string           `json:"clause_boundary"`
	Coordination           string           `json:"coordination"`
	ScopeReset             string           `json:"scope_reset"`
	NonDesign              string           `json:"non_design"`
	ScopeExclude           string           `json:"scope_exclude"`
	NegativeProtection     string           `json:"negative_protection"`
	ProtectionContinuation string           `json:"protection_continuation"`
	ProtectionUnrelated    string           `json:"protection_unrelated"`
	Rules                  []planDesignRule `json:"rules"`
	Required               []planDesignRule `json:"required_design"`
}

type designClause struct {
	file     string
	line     int
	text     string
	sentence string
	position int
}

func reviewPlanDesign(plan contracts.PlanInput) ([]contracts.PlanDesignFinding, error) {
	fields := []contracts.DesignTextBlock{
		{Name: "plan.summary", Text: plan.Summary},
		{Name: "plan.design_pattern", Text: plan.DesignPattern},
		{Name: "plan.flow_outline", Text: plan.FlowOutline},
		{Name: "plan.main_flowchart", Text: plan.MainFlowchart},
		{Name: "plan.concurrency_notes", Text: plan.ConcurrencyNotes},
		{Name: "plan.error_contract", Text: plan.ErrorContract},
		{Name: "plan.lsp_contracts", Text: plan.LSPContracts},
	}
	return ReviewDesignTextBlocks(plan.Title, plan.TargetFiles, fields)
}

func designMatchesPattern(pattern, text string) bool {
	return pattern != "" && compiledPlanRegex("(?is)"+pattern).MatchString(text)
}

func (d planDesignSpecData) splitClauses(file, source string) []designClause {
	var result []designClause
	sentRe := compiledPlanRegex("(?i)" + d.SentenceBoundary)
	coordRe := compiledPlanRegex("(?i)" + d.Coordination)
	clauseRe := compiledPlanRegex("(?i)" + d.ClauseBoundary)
	for line, text := range strings.Split(source, "\n") {
		for _, sentence := range sentRe.Split(text, -1) {
			if designMatchesPattern(d.NonDesign, sentence) {
				continue
			}
			sentence = coordRe.ReplaceAllString(sentence, "，${0}")
			for position, part := range clauseRe.Split(sentence, -1) {
				if part = strings.TrimSpace(part); part != "" {
					result = append(result, designClause{file, line + 1, part, sentence, position})
				}
			}
		}
	}
	return result
}

func (d planDesignSpecData) isPositive(c designClause) bool {
	return !designMatchesPattern(d.Negation, c.text)
}

func (d planDesignSpecData) isExcluded(pattern string, c designClause) bool {
	prefix := compiledPlanRegex("(?i)"+d.ClauseBoundary).Split(c.sentence, 2)[0]
	return designMatchesPattern(pattern, c.text) ||
		(designMatchesPattern(pattern, prefix) && !designMatchesPattern(d.ScopeReset, c.text))
}

func appendDesignFinding(out []contracts.PlanDesignFinding, rule planDesignRule, c designClause, evidence, kind string) []contracts.PlanDesignFinding {
	ref := rule.ID
	if rule.Ref != "" {
		ref = "core/review-checklist.md#" + rule.Ref
	}
	for i := range out {
		if out[i].RuleID != ref {
			continue
		}
		out[i].Title = out[i].Title + "；" + rule.Detail
		out[i].Recommendation = out[i].Recommendation + " " + rule.Action
		out[i].Evidence = out[i].Evidence + "\n" + evidence
		if kind == "draft_counterexample" {
			out[i].Kind, out[i].File, out[i].Line = kind, c.file, c.line
		}
		return out
	}
	return append(out, contracts.PlanDesignFinding{
		FindingID:      rule.ID,
		Kind:           kind,
		RuleID:         ref,
		Severity:       "fatal",
		File:           c.file,
		Line:           c.line,
		Evidence:       evidence,
		Title:          rule.Detail,
		Recommendation: rule.Action,
	})
}

func buildDesignApplicabilityText(title string, targetFiles []string, raw []designClause) string {
	var appBuf strings.Builder
	appBuf.WriteString(title)
	if len(targetFiles) > 0 {
		appBuf.WriteByte('\n')
		appBuf.WriteString(strings.Join(targetFiles, "\n"))
	}
	for _, c := range raw {
		appBuf.WriteByte('\n')
		appBuf.WriteString(c.text)
	}
	return appBuf.String()
}

func canAppendCounterexampleClause(c, next designClause, cur string, found bool, rule planDesignRule, data planDesignSpecData) bool {
	if next.file != c.file || next.line > c.line+2 {
		return false
	}
	if !found && designMatchesPattern(rule.Unless, cur) {
		return false
	}
	if found && (!designMatchesPattern(data.ProtectionContinuation, next.text) || designMatchesPattern(data.ProtectionUnrelated, next.text)) {
		return false
	}
	return len([]rune(cur))+len([]rune(next.text))+1 <= 600
}

func findCounterexampleBlock(clauses []designClause, start int, rule planDesignRule, data planDesignSpecData) (string, bool) {
	c := clauses[start]
	var blockBuf strings.Builder
	found := false
	for j := start; j < len(clauses) && j <= start+4; j++ {
		if !canAppendCounterexampleClause(c, clauses[j], blockBuf.String(), found, rule, data) {
			break
		}
		if blockBuf.Len() > 0 {
			blockBuf.WriteByte('\n')
		}
		blockBuf.WriteString(clauses[j].text)
		found = allPatternsMatch(rule.All, blockBuf.String())
		if !found && j-start >= 2 {
			break
		}
	}
	return blockBuf.String(), found
}

func allPatternsMatch(patterns []string, text string) bool {
	if len(patterns) == 0 {
		return false
	}
	for _, pattern := range patterns {
		if !designMatchesPattern(pattern, text) {
			return false
		}
	}
	return true
}

func hasPrecedingClauseProtection(c designClause, rule planDesignRule, data planDesignSpecData) bool {
	if c.position <= 0 ||
		!designMatchesPattern(`^(?:(?:并且|而且|并|且)\s*)?(?:为?每个|逐个|for\s+each\b|per\b|every\b)`, c.text) ||
		designMatchesPattern(data.ProtectionUnrelated, c.text) ||
		designMatchesPattern(`无界|无限|\b(?:unbounded|unlimited)\b`, c.text) {
		return false
	}
	previous := strings.TrimSpace(compiledPlanRegex("(?i)"+data.ClauseBoundary).Split(c.sentence, -1)[c.position-1])
	return !designMatchesPattern(data.Negation, previous) &&
		!designMatchesPattern(data.ProtectionUnrelated, previous) &&
		designMatchesPattern(rule.Unless, previous)
}

func resolveCounterexampleAnchor(clauses []designClause, start int, firstPattern, block string) designClause {
	anchor := clauses[start]
	offset := 0
	first := compiledPlanRegex("(?is)" + firstPattern).FindStringIndex(block)
	for j := start; j < len(clauses) && j <= start+4; j++ {
		if first != nil && first[0] < offset+len(clauses[j].text) {
			return clauses[j]
		}
		offset += len(clauses[j].text) + 1
	}
	return anchor
}

func evaluateCounterexampleRule(rule planDesignRule, clauses []designClause, data planDesignSpecData, out []contracts.PlanDesignFinding) []contracts.PlanDesignFinding {
	for i, c := range clauses {
		block, found := findCounterexampleBlock(clauses, i, rule, data)
		if !found {
			continue
		}
		protected := designMatchesPattern(rule.Unless, block) || hasPrecedingClauseProtection(c, rule, data)
		if !protected {
			anchor := resolveCounterexampleAnchor(clauses, i, rule.All[0], block)
			return appendDesignFinding(out, rule, anchor, block, "draft_counterexample")
		}
	}
	return out
}

func filterRequiredUsableClauses(raw []designClause, rule planDesignRule, data planDesignSpecData) ([]designClause, bool) {
	if rule.When == "" {
		return raw, true
	}
	positiveParts := make([]string, 0, len(raw))
	for _, c := range raw {
		if data.isPositive(c) {
			positiveParts = append(positiveParts, c.text)
		}
	}
	if !designMatchesPattern(rule.When, strings.Join(positiveParts, "\n")) {
		return nil, false
	}
	for i, c := range raw {
		if data.isPositive(c) && designMatchesPattern(rule.After, c.text) {
			return raw[i:], true
		}
	}
	return nil, false
}

func requiredRuleApplies(rule planDesignRule, scopeClauses []designClause, data planDesignSpecData) bool {
	scopeNegation := rule.ScopeNegation
	if scopeNegation == "" {
		scopeNegation = data.Negation
	}
	scopeParts := make([]string, 0, len(scopeClauses))
	for _, c := range scopeClauses {
		if !designMatchesPattern(scopeNegation, c.text) &&
			!data.isExcluded(rule.Exclude, c) &&
			!(designMatchesPattern(rule.ScopeIgnore, c.text) && !designMatchesPattern(rule.ScopeKeep, c.text)) {
			scopeParts = append(scopeParts, c.text)
		}
	}
	scope := strings.Join(scopeParts, "\n")
	if !designMatchesPattern(rule.Scope, scope) {
		return false
	}
	for _, pattern := range rule.ScopeAll {
		if !designMatchesPattern(pattern, scope) {
			return false
		}
	}
	return true
}

func collectRequiredProofAndBad(usable []designClause, rule planDesignRule, data planDesignSpecData) (proofText, badText string, badParts []string, badClauses []designClause, rawBad *designClause) {
	proof := make([]string, 0, len(usable))
	for _, c := range usable {
		if (data.isPositive(c) || designMatchesPattern(data.NegativeProtection, c.text)) && !data.isExcluded(data.ScopeExclude, c) {
			proof = append(proof, c.text)
		}
		if rawBad == nil && designMatchesPattern(rule.BadRaw, c.text) {
			cp := c
			rawBad = &cp
		}
		if data.isPositive(c) && !data.isExcluded(rule.Exclude, c) {
			badClauses = append(badClauses, c)
			part := c.text
			if rule.IdentifierPattern != "" {
				part = compiledPlanRegex("(?i)"+rule.IdentifierPattern).ReplaceAllString(part, "${1}identifier")
			}
			badParts = append(badParts, part)
		}
	}
	return strings.Join(proof, "\n"), strings.Join(badParts, "\n"), badParts, badClauses, rawBad
}

type requiredDesignFindingInput struct {
	rule           planDesignRule
	clauses        []designClause
	badClauses     []designClause
	badParts       []string
	badText        string
	counterexample bool
	rawBad         *designClause
	title          string
}

func buildRequiredDesignFinding(in requiredDesignFindingInput) (designClause, string, string) {
	c := designClause{"plan.title", 1, in.title, in.title, 0}
	for _, candidate := range in.clauses {
		if designMatchesPattern(in.rule.Scope, candidate.text) {
			c = candidate
			break
		}
	}
	if in.counterexample {
		anchor := compiledPlanRegex("(?is)" + in.rule.Bad).FindStringIndex(in.badText)
		return findBadAnchorClause(in.badClauses, in.badParts, anchor[0], c), in.badText[anchor[0]:anchor[1]], "draft_counterexample"
	}
	if in.rawBad != nil {
		return *in.rawBad, in.rawBad.text, "draft_counterexample"
	}
	return c, "草稿缺少所需设计证据；适用依据：" + c.text, "missing_design_evidence"
}

type requiredDesignEvalCtx struct {
	title        string
	scopeClauses []designClause
	raw          []designClause
	clauses      []designClause
	data         planDesignSpecData
}

func evaluateRequiredDesignRule(rule planDesignRule, ctx requiredDesignEvalCtx, out []contracts.PlanDesignFinding) []contracts.PlanDesignFinding {
	if !requiredRuleApplies(rule, ctx.scopeClauses, ctx.data) {
		return out
	}
	usable, ok := filterRequiredUsableClauses(ctx.raw, rule, ctx.data)
	if !ok {
		return out
	}
	text, badText, badParts, badClauses, rawBad := collectRequiredProofAndBad(usable, rule, ctx.data)
	valid := allPatternsMatch(rule.Required, text) || len(rule.Required) == 0
	counterexample := designMatchesPattern(rule.Bad, badText)
	if valid && !counterexample && rawBad == nil {
		return out
	}
	c, evidence, kind := buildRequiredDesignFinding(requiredDesignFindingInput{
		rule: rule, clauses: ctx.clauses, badClauses: badClauses, badParts: badParts,
		badText: badText, counterexample: counterexample, rawBad: rawBad, title: ctx.title,
	})
	return appendDesignFinding(out, rule, c, evidence, kind)
}

func findBadAnchorClause(badClauses []designClause, badParts []string, start int, fallback designClause) designClause {
	offset := 0
	for i, candidate := range badClauses {
		if start < offset+len(badParts[i]) {
			return candidate
		}
		offset += len(badParts[i]) + 1
	}
	return fallback
}

func ReviewDesignTextBlocks(title string, targetFiles []string, fields []contracts.DesignTextBlock) ([]contracts.PlanDesignFinding, error) {
	var data planDesignSpecData
	if err := json.Unmarshal(loadPlanDesignRulesBytes(), &data); err != nil {
		return nil, fmt.Errorf("load embedded plan design rules: %w", err)
	}
	raw := make([]designClause, 0, len(fields)*4)
	for _, field := range fields {
		raw = append(raw, data.splitClauses(field.Name, field.Text)...)
	}
	clauses := make([]designClause, 0, len(raw))
	for _, c := range raw {
		if data.isPositive(c) {
			clauses = append(clauses, c)
		}
	}
	titleAndRaw := append(data.splitClauses("plan.title", title), raw...)
	scopeClauses := make([]designClause, 0, len(titleAndRaw))
	for _, c := range titleAndRaw {
		if !data.isExcluded(data.ScopeExclude, c) {
			scopeClauses = append(scopeClauses, c)
		}
	}
	applicability := buildDesignApplicabilityText(title, targetFiles, raw)

	var out []contracts.PlanDesignFinding
	for _, rule := range data.Rules {
		if rule.Scope != "" && !designMatchesPattern(rule.Scope, applicability) {
			continue
		}
		out = evaluateCounterexampleRule(rule, clauses, data, out)
	}
	reqCtx := requiredDesignEvalCtx{
		title: title, scopeClauses: scopeClauses, raw: raw, clauses: clauses, data: data,
	}
	for _, rule := range data.Required {
		out = evaluateRequiredDesignRule(rule, reqCtx, out)
	}
	return out, nil
}

func appendPlanDesignReview(res *contracts.ReviewResult, plan contracts.PlanInput) {
	res.DesignVerdict = "PASS"
	res.BlockingFindings = []contracts.PlanDesignFinding{}
	res.DesignRecommendations = []string{}
	findings, err := reviewPlanDesign(plan)
	if err != nil {
		res.Findings = append(res.Findings, contracts.ReviewFinding{Severity: policy.SeverityBlock, RuleRef: "pre_design_rules_unavailable", Description: err.Error()})
		res.DesignVerdict = "REVISE"
		return
	}
	for _, finding := range findings {
		res.DesignVerdict = "REVISE"
		res.BlockingFindings = append(res.BlockingFindings, finding)
		res.DesignRecommendations = contracts.AppendUniqueStr(res.DesignRecommendations, finding.Recommendation)
		desc := "[" + finding.FindingID + "] " + finding.File + ":" + strconv.Itoa(finding.Line) + " " + finding.Title + "；草稿证据：" + finding.Evidence
		res.Findings = append(res.Findings, contracts.ReviewFinding{
			Severity:    policy.SeverityBlock,
			File:        finding.File,
			RuleRef:     finding.RuleID,
			Description: desc,
			Falsifier:   finding.Recommendation,
		})
	}
}
