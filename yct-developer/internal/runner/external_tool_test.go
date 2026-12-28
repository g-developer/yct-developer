package runner

import (
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestSA1019NeverBlocks(t *testing.T) {
	// RFC §4.1.4: staticcheck SA1019 (deprecated API) and ruff S101/S311/S603/S607 MUST NEVER map to block.
	forbiddenCases := []struct {
		tool string
		code string
	}{
		{"staticcheck", "SA1019"},
		{"staticcheck", "sa1019"},
		{"ruff", "S101"},
		{"ruff", "S311"},
		{"ruff", "S603"},
		{"ruff", "S607"},
	}
	for _, tc := range forbiddenCases {
		if !IsExternalCodeBlockForbidden(tc.tool, tc.code) {
			t.Fatalf("expected %s:%s to be block-forbidden", tc.tool, tc.code)
		}
		sev := SeverityForExternalFinding(tc.tool, tc.code, true)
		if sev == policy.SeverityBlock {
			t.Fatalf("RFC §4.1.4 violation: %s:%s must NEVER map to block, got %q", tc.tool, tc.code, sev)
		}
		if sev != policy.SeverityAuditRequired {
			t.Fatalf("expected %s:%s in diff to map to audit_required, got %q", tc.tool, tc.code, sev)
		}
	}

	// Uncalibrated/arbitrary codes default to audit_required, never block.
	if sev := SeverityForExternalFinding("staticcheck", "ST1000", true); sev != policy.SeverityAuditRequired {
		t.Fatalf("expected uncalibrated staticcheck ST1000 to default to audit_required, got %q", sev)
	}
	if sev := SeverityForExternalFinding("semgrep", "go.lang.security.audit", true); sev != policy.SeverityAuditRequired {
		t.Fatalf("expected semgrep finding to default to audit_required, got %q", sev)
	}

	// Calibrated allowlist codes (go vet default analyzers & staticcheck SA5xxx) MAY block when in-diff.
	if sev := SeverityForExternalFinding("go vet", "printf", true); sev != policy.SeverityBlock {
		t.Fatalf("expected calibrated go vet printf in-diff to map to block, got %q", sev)
	}
	if sev := SeverityForExternalFinding("staticcheck", "SA5000", true); sev != policy.SeverityBlock {
		t.Fatalf("expected calibrated staticcheck SA5000 in-diff to map to block, got %q", sev)
	}
	// Pre-existing baseline findings never block, even for allowlisted codes.
	if sev := SeverityForExternalFinding("staticcheck", "SA5000", false); sev != policy.SeverityAdvisory {
		t.Fatalf("expected baseline SA5000 finding (!inDiff) to map to advisory, got %q", sev)
	}
	if sev := SeverityForExternalFinding("go_vet", "printf", false); sev != policy.SeverityAdvisory {
		t.Fatalf("expected baseline go_vet finding (!inDiff) to map to advisory, got %q", sev)
	}
}

func TestExternalToolFourStateModel(t *testing.T) {
	// 1. completed with separated findings & baseline_findings
	completed := ExternalToolResult{
		Tool:     "staticcheck",
		Required: true,
		Status:   ToolStatusCompleted,
		Findings: []ExternalToolFinding{
			{Code: "SA1019", File: "a.go", Line: 10, Message: "deprecated", InDiff: true},
			{Code: "SA5000", File: "old.go", Line: 99, Message: "nil map write", InDiff: false},
		},
	}
	ClassifyExternalToolResult(&completed)
	if len(completed.Findings) != 1 || completed.Findings[0].Severity != policy.SeverityAuditRequired {
		t.Fatalf("expected 1 in-diff SA1019 finding at audit_required, got %+v", completed.Findings)
	}
	if len(completed.BaselineFindings) != 1 || completed.BaselineFindings[0].Severity != policy.SeverityAdvisory {
		t.Fatalf("expected 1 baseline finding at advisory, got %+v", completed.BaselineFindings)
	}
	if completed.OutcomeClass != ToolOutcomeCodeDefect {
		t.Fatalf("expected completed with in-diff finding to be code_defect, got %q", completed.OutcomeClass)
	}

	// 2. not_run, tool_error, timed_out on required checks MUST be classified as required_check_incomplete (NOT code_defect)
	for _, st := range []ExternalToolStatus{ToolStatusNotRun, ToolStatusToolError, ToolStatusTimedOut} {
		r := ExternalToolResult{Tool: "go_vet", Required: true, Status: st, Detail: "env issue"}
		ClassifyExternalToolResult(&r)
		if r.OutcomeClass != ToolOutcomeRequiredCheckIncomplete {
			t.Fatalf("expected status=%s required=true -> required_check_incomplete, got %q", st, r.OutcomeClass)
		}
		opt := ExternalToolResult{Tool: "staticcheck", Required: false, Status: st}
		ClassifyExternalToolResult(&opt)
		if opt.OutcomeClass != ToolOutcomeOptionalCheckIncomplete {
			t.Fatalf("expected status=%s required=false -> optional_check_incomplete, got %q", st, opt.OutcomeClass)
		}
	}

	// 3. BuildGoVetToolResult separates diff findings vs baseline vs tool_error
	vetFail := StepResult{
		Name:   "go_vet",
		Passed: false,
		Output: "pkg/foo.go:12:4: fmt.Printf format %d has arg s of wrong type string\npkg/old.go:88:2: unreachable code",
	}
	diffLines := map[string]map[int]bool{
		"pkg/foo.go": {12: true},
	}
	res := BuildGoVetToolResult(vetFail, "/repo", "/repo", diffLines, false, true)
	if res.Status != ToolStatusCompleted || res.OutcomeClass != ToolOutcomeCodeDefect {
		t.Fatalf("expected completed code_defect for vet diagnostics, got %+v", res)
	}
	if len(res.Findings) != 1 || res.Findings[0].File != "pkg/foo.go" || res.Findings[0].Severity != policy.SeverityBlock {
		t.Fatalf("expected 1 in-diff blocking go_vet finding, got %+v", res.Findings)
	}
	if len(res.BaselineFindings) != 1 || res.BaselineFindings[0].File != "pkg/old.go" || res.BaselineFindings[0].Severity != policy.SeverityAdvisory {
		t.Fatalf("expected 1 baseline advisory go_vet finding, got %+v", res.BaselineFindings)
	}

	// Non-diagnostic failure -> tool_error (required_check_incomplete)
	envFail := StepResult{
		Name:   "go_vet",
		Passed: false,
		Output: "go: go.mod file not found in current directory",
	}
	resErr := BuildGoVetToolResult(envFail, "/repo", "/repo", nil, false, true)
	if resErr.Status != ToolStatusToolError || resErr.OutcomeClass != ToolOutcomeRequiredCheckIncomplete {
		t.Fatalf("expected tool_error + required_check_incomplete when no diagnostics parsed, got %+v", resErr)
	}
}
