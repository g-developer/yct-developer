package pre

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/review"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)


var mermaidFenceRe = regexp.MustCompile("(?s)```(?:mermaid|flowchart|sequence|state)\\s*\\n(.*?)\\n```")

func loadCriticalFlowchart(absRoot string, idx int, cf contracts.PlanFlowchart, rep *contracts.GateReport, pol policy.Policy) (contracts.PlanFlowchart, bool) {
	diagram := strings.TrimSpace(cf.Diagram)
	if diagram == "" && strings.TrimSpace(cf.Path) != "" {
		raw, resolved, err := readPlanArtifactText(absRoot, cf.Path)
		if err != nil {
			contracts.AppendIssue(rep, pol, contracts.Issue{
				RuleID:  policy.RulePreDesignRedTeamFinding,
				Stage:   policy.StagePreFlight,
				File:    cf.Path,
				Message: fmt.Sprintf("declared critical_flowchart path %q could not be read: %v", cf.Path, err),
			})
			return contracts.PlanFlowchart{}, false
		}
		cf.Path = resolved
		diagram = raw
	}
	if diagram == "" {
		return contracts.PlanFlowchart{}, false
	}
	if cf.Name == "" {
		cf.Name = "critical_flowchart_" + strconv.Itoa(idx+1)
	}
	if cf.Kind == "" {
		cf.Kind = inferFlowchartKind(cf.Name, diagram)
	}
	cf.Diagram = diagram
	return cf, true
}

// collectArchitectureArtifacts gathers submitted design documents, main flowchart, and critical flowcharts
// plus extracted Mermaid blocks from Markdown design docs so Pre-Flight can review and query them uniformly.
func collectArchitectureArtifacts(absRoot string, plan contracts.PlanInput, rep *contracts.GateReport, pol policy.Policy) ([]contracts.LoadedDesignArtifact, []contracts.PlanFlowchart, string) {
	var docs []contracts.LoadedDesignArtifact
	var flowcharts []contracts.PlanFlowchart
	var searchParts []string

	if strings.TrimSpace(plan.MainFlowchart) != "" {
		flowcharts = append(flowcharts, contracts.PlanFlowchart{
			Name:    "main_flowchart",
			Kind:    "subject",
			Diagram: plan.MainFlowchart,
		})
		searchParts = append(searchParts, plan.MainFlowchart)
	}
	for i, cf := range plan.CriticalFlowcharts {
		if loaded, ok := loadCriticalFlowchart(absRoot, i, cf, rep, pol); ok {
			flowcharts = append(flowcharts, loaded)
			searchParts = append(searchParts, loaded.Name+" "+loaded.Diagram)
		}
	}
	for _, rawDoc := range plan.DesignDocs {
		body, resolved, err := readPlanArtifactText(absRoot, rawDoc)
		if err != nil {
			contracts.AppendIssue(rep, pol, contracts.Issue{
				RuleID: policy.RulePreDesignRedTeamFinding, Stage: policy.StagePreFlight,
				File: rawDoc, Message: "declared design_doc \"" + rawDoc + "\" could not be read: " + err.Error(),
			})
			continue
		}
		extracted := extractMermaidFlowchartsFromDoc(resolved, body)
		docs = append(docs, contracts.LoadedDesignArtifact{
			Label:      resolved,
			Kind:       "design_doc",
			Body:       body,
			Flowcharts: extracted,
		})
		flowcharts = append(flowcharts, extracted...)
		searchParts = append(searchParts, body)
	}
	return docs, flowcharts, strings.Join(searchParts, "\n")
}

func readPlanArtifactText(absRoot, rawPath string) (string, string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", "", fmt.Errorf("empty artifact path")
	}
	target := trimmed
	if !filepath.IsAbs(target) {
		target = contracts.ResolveAbsPath(absRoot, trimmed)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return "", trimmed, err
	}
	rel := contracts.NormalizeRelPath(absRoot, target)
	if rel == "" {
		rel = trimmed
	}
	return string(data), rel, nil
}

func extractMermaidFlowchartsFromDoc(docLabel, body string) []contracts.PlanFlowchart {
	matches := mermaidFenceRe.FindAllStringSubmatch(body, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make([]contracts.PlanFlowchart, 0, len(matches))
	for i, m := range matches {
		if len(m) < 2 {
			continue
		}
		diagram := strings.TrimSpace(m[1])
		if diagram == "" {
			continue
		}
		name := docLabel + "#diagram-" + strconv.Itoa(i+1)
		kind := inferFlowchartKind(name, diagram)
		if i == 0 && kind == "critical_path" {
			kind = "subject"
		}
		out = append(out, contracts.PlanFlowchart{
			Name:    name,
			Kind:    kind,
			Diagram: diagram,
			Path:    docLabel,
		})
	}
	return out
}

type flowchartKindSpec struct {
	kind     string
	keywords []string
}

var flowchartKindSpecs = []flowchartKindSpec{
	{kind: "sequence", keywords: []string{"sequencediagram"}},
	{kind: "state_machine", keywords: []string{"statediagram", "fsm", "lifecycle", "transition", "状态机"}},
	{kind: "concurrency", keywords: []string{"mutex", "rwmutex", "semaphore", "goroutine", "worker", "lock", "锁"}},
	{kind: "recovery", keywords: []string{"rollback", "compensat", "dlq", "fallback", "retry", "回滚", "补偿"}},
}

func inferFlowchartKind(name, diagram string) string {
	low := strings.ToLower(name + "\n" + diagram)
	for _, spec := range flowchartKindSpecs {
		if contracts.ContainsAny(low, spec.keywords...) {
			return spec.kind
		}
	}
	return "critical_path"
}

type archFindingRecorder func(severity policy.Severity, file, msg string, forceBlock bool)

type archReviewProfile struct {
	missingSeverity    policy.Severity
	incompleteSeverity policy.Severity
}

func checkMissingArchArtifacts(profile archReviewProfile, record archFindingRecorder) {
	switch profile.missingSeverity {
	case policy.SeverityBlock:
		record(policy.SeverityBlock, "",
			"strict mode multi-file/critical plan has no main_flowchart or architecture design_docs; attach a Mermaid subject flowchart and failure/concurrency diagram before coding",
			true)
	case policy.SeverityAuditRequired:
		record(policy.SeverityAuditRequired, "",
			"multi-file plan (>=3 files) has no main_flowchart or architecture design_docs; attach a subject Mermaid flowchart and failure/concurrency diagram for Pre-Flight review",
			false)
	}
}

func reviewArchDocsAndRules(plan contracts.PlanInput, docs []contracts.LoadedDesignArtifact, flowcharts []contracts.PlanFlowchart, docIncompleteSev policy.Severity, summary *contracts.ArchitectureDocReview, record archFindingRecorder) {
	blocks := make([]contracts.DesignTextBlock, 0, len(docs)+len(flowcharts))
	for _, d := range docs {
		blocks = append(blocks, contracts.DesignTextBlock{Name: d.Label, Text: d.Body})
		lowDoc := strings.ToLower(d.Body)
		if !contracts.ContainsAny(lowDoc, "error", "timeout", "rollback", "fallback", "异常", "超时", "回滚", "降级") {
			summary.MissingCriticalFlows = append(summary.MissingCriticalFlows, d.Label+":failure_contract")
			record(docIncompleteSev, d.Label, "design doc \""+d.Label+"\" lacks failure, timeout, or rollback handling documentation", false)
		}
		if !contracts.ContainsAny(lowDoc, "boundary", "interface", "module", "layer", "architecture", "边界", "架构", "分层", "接口") {
			summary.MissingCriticalFlows = append(summary.MissingCriticalFlows, d.Label+":module_boundary")
			record(docIncompleteSev, d.Label, "design doc \""+d.Label+"\" omits module boundary / dependency direction specification", false)
		}
	}
	for _, fc := range flowcharts {
		blocks = append(blocks, contracts.DesignTextBlock{Name: fc.Name, Text: fc.Diagram})
	}
	if findings, err := review.ReviewDesignTextBlocks(plan.Title, plan.TargetFiles, blocks); err == nil {
		for _, f := range findings {
			record(policy.SeverityBlock, f.File, "[arch-doc:"+f.RuleID+"] "+f.Title+" ("+f.Recommendation+")", true)
		}
	}
}

func recordSubjectGraphMetrics(idx int, fc contracts.PlanFlowchart, g parsedFlowGraph, summary *contracts.ArchitectureDocReview) {
	summary.SubgraphScopes += g.SubgraphCount
	if g.DiagramType == "sequence" {
		summary.SequenceDiagramsChecked++
	}
	if idx == 0 || fc.Kind == "subject" {
		summary.SubjectFlowNodes += len(g.Nodes)
		summary.SubjectFlowEdges += len(g.Edges)
		summary.HasFailurePath = summary.HasFailurePath || g.hasTrait("failure")
	}
}

func reviewSingleFlowchartGraph(idx int, fc contracts.PlanFlowchart, summary *contracts.ArchitectureDocReview, record archFindingRecorder) {
	g := parseFlowchartGraph(fc.Kind, fc.Diagram)
	recordSubjectGraphMetrics(idx, fc, g, summary)
	if len(g.Nodes) < 2 || len(g.Edges) == 0 {
		record(policy.SeverityAuditRequired, fc.Path,
			fmt.Sprintf("flowchart %q has insufficient structure (%d nodes, %d edges); express directional transitions (e.g. A --> B) covering normal and failure paths", fc.Name, len(g.Nodes), len(g.Edges)),
			false)
		return
	}
	needsFailureBranch := g.hasTrait("io") || g.hasTrait("lock") || g.hasTrait("state_machine")
	if len(g.Edges) >= 3 && needsFailureBranch && !g.hasTrait("failure") {
		summary.MissingCriticalFlows = append(summary.MissingCriticalFlows, fc.Name+":error_or_rollback_path")
		record(policy.SeverityAuditRequired, fc.Path,
			"flowchart \""+fc.Name+"\" depicts I/O, locking, or state transitions on the happy path only without explicit error/timeout/rollback branches",
			false)
	}
	emitGraphHazardFindings(fc, g, record)
}

func emitGraphHazardFindings(fc contracts.PlanFlowchart, g parsedFlowGraph, record archFindingRecorder) {
	for _, viol := range g.LockIOViolations {
		record(policy.SeverityBlock, fc.Path,
			"flowchart \""+fc.Name+"\" routes blocking I/O inside a held lock critical section ("+viol+"); perform I/O outside lock or snapshot state first",
			true)
	}
	for _, asyncIssue := range g.AsyncTimingIssues {
		record(policy.SeverityAuditRequired, fc.Path,
			"diagram \""+fc.Name+"\" has async concurrency/callback timing hazard: "+asyncIssue,
			false)
	}
	for _, unrel := range g.UnreleasedLockPaths {
		record(policy.SeverityAuditRequired, fc.Path,
			"diagram \""+fc.Name+"\" may leave lock unreleased: "+unrel,
			false)
	}
	for _, bypass := range g.StateBypassPaths {
		record(policy.SeverityAuditRequired, fc.Path,
			"state flowchart \""+fc.Name+"\" allows retry/replay transition directly to terminal state ("+bypass+"), bypassing intermediate in-flight validation",
			false)
	}
}

func resolveArchReviewProfile(pol policy.Policy, in contracts.PreArchReviewInput) archReviewProfile {
	isMulti := len(in.Plan.TargetFiles) >= 3
	isCrit := containsCriticalDomainPlan(in.Plan, in.MigSnippets, pol.Runtime) || in.Opts.Review
	if pol.Mode == policy.ModeStrict {
		if isMulti || isCrit {
			return archReviewProfile{missingSeverity: policy.SeverityBlock, incompleteSeverity: policy.SeverityAuditRequired}
		}
		return archReviewProfile{incompleteSeverity: policy.SeverityAuditRequired}
	}
	if isMulti {
		return archReviewProfile{missingSeverity: policy.SeverityAuditRequired, incompleteSeverity: policy.SeverityAuditRequired}
	}
	if isCrit {
		return archReviewProfile{incompleteSeverity: policy.SeverityAuditRequired}
	}
	return archReviewProfile{incompleteSeverity: policy.SeverityAdvisory}
}

// reviewPreArchitectureAndFlowcharts validates architecture docs, subject main flowchart,
// and critical path flowcharts before coding begins.
func reviewPreArchitectureAndFlowcharts(pol policy.Policy, in contracts.PreArchReviewInput, rep *contracts.GateReport) {
	summary := &contracts.ArchitectureDocReview{FlowchartsChecked: len(in.Flowcharts)}
	for _, d := range in.Docs {
		summary.DesignDocsChecked = append(summary.DesignDocsChecked, d.Label)
	}
	recordFinding := func(severity policy.Severity, file, msg string, forceBlock bool) {
		summary.Findings = append(summary.Findings, msg)
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RulePreDesignRedTeamFinding, Stage: policy.StagePreFlight,
			Severity: severity, SeverityMode: contracts.ForceBlockMode(forceBlock), File: file, Message: msg,
		})
	}
	profile := resolveArchReviewProfile(pol, in)
	if len(in.Flowcharts) == 0 && len(in.Docs) == 0 && profile.missingSeverity != "" {
		summary.MissingCriticalFlows = append(summary.MissingCriticalFlows, "main_flowchart", "critical_flowcharts/design_docs")
		checkMissingArchArtifacts(profile, recordFinding)
	}
	if len(in.Docs) > 0 || len(in.Flowcharts) > 0 {
		reviewArchDocsAndRules(in.Plan, in.Docs, in.Flowcharts, profile.incompleteSeverity, summary, recordFinding)
	}
	for i, fc := range in.Flowcharts {
		reviewSingleFlowchartGraph(i, fc, summary, recordFinding)
	}
	rep.ArchitectureReview = summary
	finalizeArchReviewStatus(rep, summary, len(in.Docs), len(in.Flowcharts))
}

func finalizeArchReviewStatus(rep *contracts.GateReport, summary *contracts.ArchitectureDocReview, docCount, fcCount int) {
	if len(summary.Findings) == 0 && fcCount+docCount == 0 {
		contracts.SetCheck(rep, "architecture_flowchart", "skipped", "no design_docs or main_flowchart supplied")
		return
	}
	if len(summary.Findings) == 0 {
		contracts.SetCheck(rep, "architecture_flowchart", "pass", fmt.Sprintf("docs=%d flowcharts=%d seq=%d subgraphs=%d nodes=%d edges=%d",
			docCount, fcCount, summary.SequenceDiagramsChecked, summary.SubgraphScopes, summary.SubjectFlowNodes, summary.SubjectFlowEdges))
		return
	}
	status := "warn"
	for _, f := range rep.Issues {
		if f.RuleID == policy.RulePreDesignRedTeamFinding && f.Severity == policy.SeverityBlock {
			status = "block"
			break
		}
	}
	contracts.SetCheck(rep, "architecture_flowchart", status, fmt.Sprintf("docs=%d flowcharts=%d findings=%d", docCount, fcCount, len(summary.Findings)))
}
