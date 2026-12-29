// Package audit implements high-order architecture/layout/concurrency audits and dependent transaction-caller checks.
package audit

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
)

func highOrderIssueKey(f crosslang.HighOrderIssue) string {
	return f.ID + "|" + f.File + "|" + strconv.Itoa(f.Line) + "|" + f.Detail
}

// In/Post already evaluated GodStruct with configured thresholds, changed lines, and waivers.
var suppressedDirectEmissionRules = map[string]bool{
	crosslang.SigArchGodStruct: true,
}

var highOrderInFlightStrictRules = map[string]bool{
	crosslang.SigArchGodFile:         true,
	crosslang.SigArchBooleanOptions:  true,
	crosslang.SigArchStatefulClosure: true,
	crosslang.SigArchTransportSQL:    true,
}

func resolveHighOrderSeverity(repStage policy.Stage, pol policy.Policy, finding crosslang.HighOrderIssue, enforce bool) (policy.Severity, bool) {
	force := enforce
	if repStage == policy.StageInFlight && highOrderInFlightStrictRules[finding.ID] {
		force = pol.EffectiveStrict(false) || pol.Runtime.EffectiveStopMode() == "enforce"
	}
	sev := policy.SeverityAuditRequired
	switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
	case string(policy.SeverityAdvisory):
		sev = policy.SeverityAdvisory
		force = false
	case string(policy.SeverityBlock):
		sev = policy.SeverityBlock
	}
	return sev, force
}

func appendSingleHighOrderFinding(rep *contracts.GateReport, pol policy.Policy, finding crosslang.HighOrderIssue, enforce bool, seen map[string]bool) (bool, bool) {
	if suppressedDirectEmissionRules[finding.ID] {
		return false, false
	}
	k := highOrderIssueKey(finding)
	if seen[k] {
		return false, false
	}
	seen[k] = true
	sev, force := resolveHighOrderSeverity(rep.Stage, pol, finding, enforce)
	sevMode := contracts.SeverityPreserveExact
	if force {
		sevMode = contracts.SeverityForceBlock
	}
	prefix := "MUST_FIX"
	if sev == policy.SeverityAdvisory {
		prefix = "ADVISORY"
	}
	rep.HighOrderIssues = append(rep.HighOrderIssues, finding)
	contracts.AppendIssue(rep, pol, contracts.Issue{
		RuleID:       finding.ID,
		Stage:        rep.Stage,
		Scope:        "diff",
		File:         finding.File,
		Line:         finding.Line,
		Severity:     sev,
		SeverityMode: sevMode,
		ReasonCode:   "high_order_design",
		Message:      prefix + " [" + finding.ID + "] " + finding.Detail + " Action: " + finding.Action,
	})
	return force || sev == policy.SeverityBlock, sev == policy.SeverityAuditRequired
}

func appendHighOrderIssues(rep *contracts.GateReport, pol policy.Policy, issues []crosslang.HighOrderIssue, gaps []crosslang.HighOrderGap, enforce bool) {
	hasBlocking := rep.Checks["high_order_design"].Status == "block"
	hasAudit := rep.Checks["high_order_design"].Status == "audit_required"
	seen := make(map[string]bool, len(rep.HighOrderIssues)+len(issues))
	for _, existing := range rep.HighOrderIssues {
		seen[highOrderIssueKey(existing)] = true
		if existing.Severity == string(policy.SeverityBlock) {
			hasBlocking = true
		} else if existing.Severity != string(policy.SeverityAdvisory) {
			hasAudit = true
		}
	}
	for _, finding := range issues {
		blk, aud := appendSingleHighOrderFinding(rep, pol, finding, enforce, seen)
		hasBlocking = hasBlocking || blk
		hasAudit = hasAudit || aud
	}
	for _, gap := range gaps {
		rep.HighOrderGaps = append(rep.HighOrderGaps, gap)
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID:       "high_order_analysis_incomplete",
			Stage:        rep.Stage,
			Scope:        "diff",
			File:         gap.File,
			Severity:     policy.SeverityAuditRequired,
			SeverityMode: contracts.ForceBlockMode(enforce),
			ReasonCode:   "high_order_analysis_incomplete",
			Message:      "高阶分析覆盖不完整：" + gap.Reason,
		})
	}
	updateHighOrderCheckStatus(rep, len(gaps), hasBlocking, hasAudit)
}

func updateHighOrderCheckStatus(rep *contracts.GateReport, gapCount int, hasBlocking, hasAudit bool) {
	if gapCount > 0 {
		contracts.SetCheck(rep, "high_order_design", "degraded", fmt.Sprintf("issues=%d coverage_gaps=%d", len(rep.HighOrderIssues), len(rep.HighOrderGaps)))
		return
	}
	if len(rep.HighOrderIssues) == 0 {
		contracts.SetCheck(rep, "high_order_design", "pass", "shared native observation completed")
		return
	}
	status := "advisory"
	if hasBlocking {
		status = "block"
	} else if hasAudit {
		status = "audit_required"
	}
	contracts.SetCheck(rep, "high_order_design", status, fmt.Sprintf("issues=%d", len(rep.HighOrderIssues)))
}

func emitBaselineHighOrderItems(rep *contracts.GateReport, pol policy.Policy, baselineIssues []crosslang.HighOrderIssue, baselineGaps []crosslang.HighOrderGap) {
	seen := make(map[string]bool, len(baselineIssues))
	for _, iss := range baselineIssues {
		if suppressedDirectEmissionRules[iss.ID] {
			continue
		}
		k := highOrderIssueKey(iss)
		if seen[k] {
			continue
		}
		seen[k] = true
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID:       iss.ID,
			Stage:        rep.Stage,
			File:         iss.File,
			Line:         iss.Line,
			Severity:     policy.SeverityAdvisory,
			SeverityMode: contracts.SeverityPreserveExact,
			Scope:        "baseline",
			ReasonCode:   "high_order_design",
			Message:      "[baseline] [" + iss.ID + "] " + iss.Detail,
			Waived:       true,
			WaiveNote:    "pre-existing repo baseline finding",
		})
	}
	for _, gap := range baselineGaps {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID:       "high_order_analysis_incomplete",
			Stage:        rep.Stage,
			File:         gap.File,
			Severity:     policy.SeverityAdvisory,
			SeverityMode: contracts.SeverityPreserveExact,
			Scope:        "baseline",
			ReasonCode:   "high_order_analysis_incomplete",
			Message:      "[baseline] 高阶分析覆盖不完整：" + gap.Reason,
			Waived:       true,
			WaiveNote:    "pre-existing repo baseline coverage gap",
		})
	}
}
