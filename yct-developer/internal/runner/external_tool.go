package runner

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

// ExternalToolStatus models the strict 4-state execution outcome for external static analyzers (§4.1.4).
// It separates "required check incomplete" (not_run / tool_error / timed_out) from "code defect" (completed with findings).
type ExternalToolStatus string

const (
	ToolStatusCompleted ExternalToolStatus = "completed"
	ToolStatusNotRun    ExternalToolStatus = "not_run"
	ToolStatusToolError ExternalToolStatus = "tool_error"
	ToolStatusTimedOut  ExternalToolStatus = "timed_out"
)

// ExternalToolOutcomeClass distinguishes verified defects from incomplete tool execution.
const (
	ToolOutcomeOK                      = "ok"
	ToolOutcomeCodeDefect              = "code_defect"
	ToolOutcomeRequiredCheckIncomplete = "required_check_incomplete"
	ToolOutcomeOptionalCheckIncomplete = "optional_check_incomplete"
)

// ExternalToolFinding represents one diagnostic emitted by an external static analyzer.
type ExternalToolFinding struct {
	Tool       string          `json:"tool"`
	Code       string          `json:"code"`
	File       string          `json:"file,omitempty"`
	Line       int             `json:"line,omitempty"`
	Message    string          `json:"message"`
	InDiff     bool            `json:"in_diff"`
	Severity   policy.Severity `json:"severity"`
	ReasonCode string          `json:"reason_code,omitempty"`
}

// ExternalToolResult captures the structured 4-state result of an external static analyzer run,
// strictly separating diff-attributed findings from pre-existing baseline_findings.
type ExternalToolResult struct {
	Tool             string                `json:"tool"`
	Required         bool                  `json:"required,omitempty"`
	Status           ExternalToolStatus    `json:"status"`
	Command          string                `json:"command,omitempty"`
	DurationMS       int64                 `json:"duration_ms,omitempty"`
	Detail           string                `json:"detail,omitempty"`
	OutcomeClass     string                `json:"outcome_class,omitempty"`
	Findings         []ExternalToolFinding `json:"findings,omitempty"`
	BaselineFindings []ExternalToolFinding `json:"baseline_findings,omitempty"`
}

// Explicit block-forbidden external analyzer codes (§4.1.4): these MUST NEVER map to SeverityBlock.
var blockForbiddenExternalCodes = map[string]map[string]bool{
	"staticcheck": {
		"SA1019": true, // deprecated API usage — advisory/audit_required only, never hard block
	},
	"ruff": {
		"S101": true, // assert usage
		"S311": true, // standard pseudo-random generator
		"S603": true, // subprocess call check
		"S607": true, // partial executable path
	},
}

// Calibrated block allowlist (§4.1.4): ONLY calibrated low-FP analyzers attributed to the current diff may block.
var calibratedBlockAllowlist = map[string]map[string]bool{
	"go_vet": {
		"go_vet":           true,
		"vet":              true,
		"appends":          true,
		"asmdecl":          true,
		"assign":           true,
		"atomic":           true,
		"bools":            true,
		"buildtag":         true,
		"cgocall":          true,
		"composites":       true,
		"copylocks":        true,
		"defers":           true,
		"directive":        true,
		"errorsas":         true,
		"framepointer":     true,
		"httpresponse":     true,
		"ifaceassert":      true,
		"loopclosure":      true,
		"lostcancel":       true,
		"nilfunc":          true,
		"printf":           true,
		"shift":            true,
		"sigchanyzer":      true,
		"slog":             true,
		"stdmethods":       true,
		"stdversion":       true,
		"stringintconv":    true,
		"structtag":        true,
		"testinggoroutine": true,
		"tests":            true,
		"timeformat":       true,
		"unmarshal":        true,
		"unreachable":      true,
		"unsafeptr":        true,
		"unusedresult":     true,
	},
	"staticcheck": {
		"SA5000": true,
		"SA5001": true,
		"SA5002": true,
		"SA5003": true,
		"SA5004": true,
		"SA5005": true,
		"SA5007": true,
		"SA5008": true,
		"SA5009": true,
		"SA5010": true,
		"SA5011": true,
		"SA5012": true,
	},
}

func normalizeToolName(tool string) string {
	t := strings.ToLower(strings.TrimSpace(tool))
	switch t {
	case "go vet", "govet", "go-vet":
		return "go_vet"
	default:
		return t
	}
}

// IsExternalCodeBlockForbidden reports whether a (tool, code) pair is explicitly forbidden from mapping to block.
func IsExternalCodeBlockForbidden(tool, code string) bool {
	nt := normalizeToolName(tool)
	nc := strings.ToUpper(strings.TrimSpace(code))
	if m, ok := blockForbiddenExternalCodes[nt]; ok {
		return m[nc]
	}
	return false
}

// SeverityForExternalFinding maps an external static analyzer diagnostic to a v2 severity
// strictly obeying §4.1.4:
//   - Pre-existing baseline findings (!inDiffScope) never block (SeverityAdvisory).
//   - Block-forbidden codes (staticcheck SA1019, ruff S101/S311/S603/S607) never block (SeverityAuditRequired).
//   - Only calibrated allowlisted codes (go vet default analyzers, staticcheck SA5xxx subset) may return SeverityBlock.
//   - All other codes default to SeverityAuditRequired.
func SeverityForExternalFinding(tool, code string, inDiffScope bool) policy.Severity {
	if !inDiffScope {
		return policy.SeverityAdvisory
	}
	nt := normalizeToolName(tool)
	rawCode := strings.TrimSpace(code)
	if IsExternalCodeBlockForbidden(nt, rawCode) {
		return policy.SeverityAuditRequired
	}
	if allow, ok := calibratedBlockAllowlist[nt]; ok {
		if nt == "go_vet" {
			if rawCode == "" || allow[strings.ToLower(rawCode)] {
				return policy.SeverityBlock
			}
		} else if allow[strings.ToUpper(rawCode)] {
			return policy.SeverityBlock
		}
	}
	return policy.SeverityAuditRequired
}

// ClassifyExternalToolResult normalizes findings vs baseline_findings and sets OutcomeClass so
// strict CI can distinguish "required_check_incomplete" from "code_defect".
func ClassifyExternalToolResult(res *ExternalToolResult) {
	if res == nil {
		return
	}
	res.Tool = normalizeToolName(res.Tool)
	res.Findings, res.BaselineFindings = partitionExternalFindings(res.Tool, res.Findings, res.BaselineFindings)
	applyExternalToolOutcome(res)
}

func partitionExternalFindings(tool string, diffIn, baseIn []ExternalToolFinding) ([]ExternalToolFinding, []ExternalToolFinding) {
	var diffFindings []ExternalToolFinding
	var baseFindings []ExternalToolFinding
	all := make([]ExternalToolFinding, 0, len(diffIn)+len(baseIn))
	all = append(all, diffIn...)
	all = append(all, baseIn...)
	for _, f := range all {
		f.Tool = tool
		f.Severity = SeverityForExternalFinding(tool, f.Code, f.InDiff)
		if f.InDiff {
			if f.ReasonCode == "" {
				f.ReasonCode = "external_tool_finding"
			}
			diffFindings = append(diffFindings, f)
			continue
		}
		if f.ReasonCode == "" {
			f.ReasonCode = "external_tool_baseline_finding"
		}
		baseFindings = append(baseFindings, f)
	}
	return diffFindings, baseFindings
}

func applyExternalToolOutcome(res *ExternalToolResult) {
	incompleteOutcome := ToolOutcomeOptionalCheckIncomplete
	if res.Required {
		incompleteOutcome = ToolOutcomeRequiredCheckIncomplete
	}
	switch res.Status {
	case ToolStatusNotRun, ToolStatusToolError, ToolStatusTimedOut:
		res.OutcomeClass = incompleteOutcome
	case ToolStatusCompleted:
		if hasActionableExternalFinding(res.Findings) {
			res.OutcomeClass = ToolOutcomeCodeDefect
		} else {
			res.OutcomeClass = ToolOutcomeOK
		}
	default:
		res.Status = ToolStatusToolError
		res.OutcomeClass = incompleteOutcome
	}
}

func hasActionableExternalFinding(findings []ExternalToolFinding) bool {
	for _, f := range findings {
		if f.Severity == policy.SeverityBlock || f.Severity.IsAuditRequired() {
			return true
		}
	}
	return false
}

var goVetDiagLineRe = regexp.MustCompile(`^([^\s:]+\.go):(\d+)(?::(\d+))?:\s*(.+)$`)

// BuildGoVetToolResult converts a runner go_vet StepResult into a 4-state ExternalToolResult.
func BuildGoVetToolResult(step StepResult, modRoot, repoRoot string, diffLines map[string]map[int]bool, auditAll bool, required bool) ExternalToolResult {
	res := ExternalToolResult{
		Tool:       "go_vet",
		Required:   required,
		Command:    step.Command,
		DurationMS: step.DurationMS,
	}
	if resolveEarlyGoVetResult(&res, step) {
		ClassifyExternalToolResult(&res)
		return res
	}

	// Non-zero exit: parse go vet diagnostic lines (`file.go:line:col: msg`).
	// If no diagnostic lines exist, classify as tool_error (e.g. broken toolchain/env) rather than code_defect.
	for _, rawLine := range strings.Split(strings.ReplaceAll(step.Output, "\r\n", "\n"), "\n") {
		if finding, ok := parseGoVetDiagLine(rawLine, modRoot, repoRoot, diffLines, auditAll); ok {
			res.Findings = append(res.Findings, finding)
		}
	}
	if len(res.Findings) == 0 {
		res.Status = ToolStatusToolError
	} else {
		res.Status = ToolStatusCompleted
	}
	res.Detail = step.Output
	ClassifyExternalToolResult(&res)
	return res
}

func resolveEarlyGoVetResult(res *ExternalToolResult, step StepResult) bool {
	switch {
	case step.Skipped:
		res.Status = ToolStatusNotRun
		res.Detail = step.SkipReason
		return true
	case step.TimedOut:
		res.Status = ToolStatusTimedOut
		res.Detail = step.Output
		return true
	case step.Passed:
		res.Status = ToolStatusCompleted
		res.Detail = "0 diagnostics"
		return true
	default:
		return false
	}
}

func parseGoVetDiagLine(rawLine, modRoot, repoRoot string, diffLines map[string]map[int]bool, auditAll bool) (ExternalToolFinding, bool) {
	m := goVetDiagLineRe.FindStringSubmatch(strings.TrimSpace(rawLine))
	if m == nil {
		return ExternalToolFinding{}, false
	}
	fileRel := normalizeVetRelPath(filepath.ToSlash(m[1]), modRoot, repoRoot)
	lineNo, err := strconv.Atoi(m[2])
	if err != nil || lineNo < 0 {
		lineNo = 0
	}
	return ExternalToolFinding{
		Tool:    "go_vet",
		Code:    "go_vet",
		File:    fileRel,
		Line:    lineNo,
		Message: strings.TrimSpace(m[4]),
		InDiff:  isVetLineInDiff(fileRel, lineNo, diffLines, auditAll),
	}, true
}

func normalizeVetRelPath(fileRel, modRoot, repoRoot string) string {
	if modRoot == "" || repoRoot == "" {
		return fileRel
	}
	absFile := filepath.Join(modRoot, filepath.FromSlash(fileRel))
	if r, err := filepath.Rel(repoRoot, absFile); err == nil && !strings.HasPrefix(r, "..") {
		return filepath.ToSlash(r)
	}
	return fileRel
}

func isVetLineInDiff(fileRel string, lineNo int, diffLines map[string]map[int]bool, auditAll bool) bool {
	if auditAll || len(diffLines) == 0 {
		return true
	}
	lineSet, ok := diffLines[fileRel]
	if !ok {
		return false
	}
	return len(lineSet) == 0 || lineSet[lineNo]
}
