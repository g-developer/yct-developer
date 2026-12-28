package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/stages"
)

func emitHookBlockStderr(rep stages.GateReport) {
	var sb strings.Builder
	for _, iss := range rep.Issues {
		if iss.Severity != policy.SeverityBlock {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString("BLOCK ")
		sb.WriteString(iss.RuleID)
		sb.WriteString(" (")
		sb.WriteString(iss.File)
		if iss.Line > 0 {
			sb.WriteByte(':')
			sb.WriteString(strconv.Itoa(iss.Line))
		}
		sb.WriteString("): ")
		sb.WriteString(iss.Message)
	}
	if sb.Len() > 0 {
		fmt.Fprintln(os.Stderr, sb.String())
	}
}

func printReport(rep stages.GateReport, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(os.Stderr, "encode report json: %v\n", err)
		}
		return
	}
	printReportSummary(rep)
	printReportIssues(rep.Issues)
	printReportExecution(rep)
	printReportReview(rep)
	printReportDiagnostics(rep)
}

func printReportSummary(rep stages.GateReport) {
	fmt.Printf("[%s] status=%s mode=%s strict=%v top_k=%d/%d qdrant=%s issues=%d (block=%d audit_required=%d advisory=%d waived=%d)\n",
		rep.Stage, rep.Status, rep.PolicyMode, rep.EffectiveStrict, rep.Retrieval.TopKApplied, rep.Retrieval.MaxTopK, rep.Retrieval.QdrantStatus,
		rep.Counts.Total, rep.Counts.Block, rep.Counts.AuditRequired, rep.Counts.Advisory, rep.Counts.Waived)
	// Mandatory top-of-report transparency line (§4.1.1 & §4.1.2): skipped_files, anti-bypass counters, and separated build/vet vs wire compatibility status.
	fmt.Printf("  summary: skipped_files=%d (%s) generated_header_introduced=%d waiver_introduced=%d third_party_patched=%d",
		rep.FileAudit.SkippedTotal, stages.FormatSkippedSummary(rep.FileAudit.SkippedByClass),
		rep.FileAudit.GeneratedHeaderCount, rep.FileAudit.WaiverIntroducedCount, rep.FileAudit.ThirdPartyPatchedCount)
	if rep.BuildVetStatus != "" || rep.WireCompatStatus != "" {
		bv := rep.BuildVetStatus
		if bv == "" {
			bv = "n/a"
		}
		wc := rep.WireCompatStatus
		if wc == "" {
			wc = "n/a"
		}
		fmt.Printf(" build_and_vet=%s wire_compat=%s", bv, wc)
	}
	fmt.Println()
	if len(rep.FileAudit.PatchedThirdPartyFiles) > 0 {
		fmt.Printf("  ALERT third_party_patched: %s\n", strings.Join(rep.FileAudit.PatchedThirdPartyFiles, ", "))
	}
	if rep.FailOnNewOnly && rep.BaselineCounts != nil && rep.AddedCounts != nil {
		fmt.Printf("  fail_on_new_only=true baseline(total=%d block=%d audit=%d advisory=%d waived=%d) added(total=%d block=%d audit=%d advisory=%d waived=%d)\n",
			rep.BaselineCounts.Total, rep.BaselineCounts.Block, rep.BaselineCounts.AuditRequired, rep.BaselineCounts.Advisory, rep.BaselineCounts.Waived,
			rep.AddedCounts.Total, rep.AddedCounts.Block, rep.AddedCounts.AuditRequired, rep.AddedCounts.Advisory, rep.AddedCounts.Waived)
	}
}

func printReportIssues(issues []stages.Issue) {
	for _, iss := range issues {
		loc := iss.File
		if iss.Line > 0 {
			loc = iss.File + ":" + strconv.Itoa(iss.Line)
		}
		reasonTag := ""
		if iss.ReasonCode != "" {
			reasonTag = " [" + iss.ReasonCode + "]"
		}
		if loc != "" {
			fmt.Printf("  - %-14s %-28s (%s)%s %s\n", strings.ToUpper(string(iss.Severity)), iss.RuleID, loc, reasonTag, iss.Message)
		} else {
			fmt.Printf("  - %-14s %-28s%s %s\n", strings.ToUpper(string(iss.Severity)), iss.RuleID, reasonTag, iss.Message)
		}
	}
}

func printReportExecution(rep stages.GateReport) {
	if len(rep.Execution) == 0 {
		return
	}
	fmt.Println("Execution:")
	for _, st := range rep.Execution {
		state := "PASS"
		if st.Skipped {
			state = "SKIP (" + st.SkipReason + ")"
		} else if !st.Passed {
			state = "FAIL"
		}
		fmt.Printf("  * %-14s %-6s (%dms) %s\n", st.Name, state, st.DurationMS, st.Command)
	}
}

func printReportReview(rep stages.GateReport) {
	if rep.Review == nil || !rep.Review.Performed {
		return
	}
	fmt.Printf("Review (%s): verdict=%s design=%s — %s\n", rep.Review.Reviewer, rep.Review.Verdict, rep.Review.DesignVerdict, rep.Review.Summary)
	for _, finding := range rep.Review.BlockingFindings {
		fmt.Printf("  MUST_FIX [%s] %s:%d %s\n    %s\n", finding.FindingID, finding.File, finding.Line, finding.Title, finding.Recommendation)
	}
}

func printReportDiagnostics(rep stages.GateReport) {
	if len(rep.TopRootCauses) > 0 {
		fmt.Println("Top Root Causes:")
		for i, rc := range rep.TopRootCauses {
			if i >= 5 {
				break
			}
			fmt.Printf("  %d. [%s] %s (count=%d, block=%d, audit=%d, advisory=%d)\n",
				i+1, rc.Key, rc.Label, rc.Count, rc.Blocking, rc.Audit, rc.Advisory)
		}
	}
	if len(rep.PackageHealth) > 0 {
		fmt.Println("Package Health Delta:")
		for i, ph := range rep.PackageHealth {
			if i >= 5 {
				break
			}
			fmt.Printf("  - %-36s net_delta=%+d total=%d diff=%d baseline=%d (block=%d audit=%d)\n",
				ph.Package, ph.NetDelta, ph.Total, ph.DiffOrNew, ph.BaselineOrWaived, ph.Block, ph.AuditRequired)
		}
	}
	if len(rep.Retrieval.Rules) > 0 {
		fmt.Printf("Top-%d Rules (%s):\n", len(rep.Retrieval.Rules), rep.Retrieval.QdrantStatus)
		for i, r := range rep.Retrieval.Rules {
			seenTag := ""
			if r.AlreadySeen {
				seenTag = " [seen]"
			}
			fmt.Printf("  %2d. [%s]%s %s (score=%.2f) -> %s\n", i+1, r.ID, seenTag, r.Title, r.Score, r.Action)
		}
	}
}
