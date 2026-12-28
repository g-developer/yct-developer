package stages

import "github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"

// MergePostAndDeepAuditFindings merges Track A (`post`) GateReport issues and Track B
// (`deep-audit`) HighLevelSignals using the single-source CanonicalRuleFamily mapping
// so identical complexity/ISP/SRP/branch/layer issues never double-report across tracks
// while preserving the highest severity and grounded evidence anchors.
func MergePostAndDeepAuditFindings(post GateReport, signals []crosslang.HighLevelSignal) []crosslang.UnifiedFinding {
	views := make([]crosslang.TrackAFindingView, 0, len(post.Issues))
	for _, iss := range post.Issues {
		views = append(views, crosslang.TrackAFindingView{
			RuleID:          iss.RuleID,
			CanonicalFamily: iss.CanonicalFamily,
			DedupKey:        iss.DedupKey,
			Severity:        string(iss.Severity.Canonical()),
			Confidence:      iss.Confidence,
			File:            iss.File,
			Line:            iss.Line,
			Symbol:          iss.Symbol,
			Message:         iss.Message,
			Waived:          iss.Waived,
		})
	}
	return crosslang.MergeTrackAAndTrackB(views, signals)
}
