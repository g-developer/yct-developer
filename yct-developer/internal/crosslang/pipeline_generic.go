package crosslang

import (
	"regexp"
	"strings"
)

var (
	multiSrcPairRe           = regexp.MustCompile(`(?i)\b(?:primary\w*|source_?a\w*|src_?a\w*|provider_?a\w*|upstream_?a\w*|feed_?a\w*)\b[\s\S]{0,240}\b(?:secondary\w*|fallback\w*|source_?b\w*|src_?b\w*|provider_?b\w*|upstream_?b\w*|feed_?b\w*)\b`)
	multiSrcMergeRe          = regexp.MustCompile(`(?i)(?:\?\?|\|\||\bor\b|\bcoalesce\b|if\s+[^;\n]*(?:==\s*0|==\s*nil|==\s*null|is\s+none)|==\s*null\s*\?)`)
	multiSrcNumericContextRe = regexp.MustCompile(`(?i)(?:(?:^|[^a-z0-9])(?:metrics?|values?|val|rates?|ratios?|scores?|amounts?|prices?|quotes?|counts?|totals?|sum|avg|mean|latency|throughput|costs?|weights?|percent|pct|float(?:32|64)?|int64|decimal|number)(?:$|[^a-z0-9])|\b(?:primary|secondary|fallback|source_?[ab]|src_?[ab]|provider_?[ab]|upstream_?[ab]|feed_?[ab])(?:_?(?:metrics?|values?|val|rates?|ratios?|scores?|amounts?|prices?|quotes?|counts?|totals?|sum|avg|mean|latency|throughput|costs?|weights?|percent|pct|num(?:ber)?))\b|(?:==\s*0\b|<=\s*0\b|\bmath\.))`)
	multiSrcCamelMetricRe    = regexp.MustCompile(`(?:Metric|Value|Val|Rate|Ratio|Score|Amount|Price|Quote|Count|Total|Sum|Avg|Mean|Latency|Throughput|Cost|Weight|Percent|Pct|Float|Decimal|Number)(?:[A-Z0-9_]|$|[^a-z])`)
	lateEventDropRe          = regexp.MustCompile(`(?i)\b(?:event_?time|event_?ts|occurred_?at)\b[^\n]*(?:<|\.before\s*\()[^\n]*\b(?:watermark|cutoff|window_?start|cursor)\b`)

	multiSrcReconcileKeywords = []string{
		"reconcil", "drift", "normaliz", "tolerance", "unit", "scale", "delta", "mismatch",
		"crosscheck", "cross_check", "discrepancy", "diverge", "deviat", "spread",
		"diff_pct", "diffpct", "math.abs", "fabs", "abs(",
		"compare_source", "validate_source", "consistency",
	}

	multiSrcSecondaryTokens = []string{
		"secondary", "fallback", "source_b", "sourceb", "provider_b", "providerb", "feed_b", "feedb",
	}

	lateEventHandlingTokens = []string{
		"dlq", "dead_letter", "deadletter", "side_output", "sideoutput",
		"allowed_lateness", "allowedlateness", "late_buffer", "reprocess", "backfill",
	}
)

func hasAnySubstring(text string, tokens []string) bool {
	for _, tok := range tokens {
		if strings.Contains(text, tok) {
			return true
		}
	}
	return false
}

func hasMultiSourceNumericContext(bodyLow string, bodyLines []string) bool {
	if multiSrcNumericContextRe.MatchString(bodyLow) {
		return true
	}
	for _, line := range bodyLines {
		if multiSrcCamelMetricRe.MatchString(line) {
			return true
		}
	}
	return false
}

func findMultiSourceDriftLine(startLine int, bodyLines []string) int {
	for off, raw := range bodyLines {
		if hasAnySubstring(strings.ToLower(raw), multiSrcSecondaryTokens) {
			return startLine + off
		}
	}
	return startLine
}

func findSilentLateDropLine(startLine int, bodyLines []string) int {
	for off, raw := range bodyLines {
		if !lateEventDropRe.MatchString(raw) {
			continue
		}
		win := strings.ToLower(strings.Join(bodyLines[off:minInt(len(bodyLines), off+4)], "\n"))
		if strings.Contains(win, "continue") || strings.Contains(win, "return") || strings.Contains(win, "pass") {
			return startLine + off
		}
	}
	return 0
}

type genericPipelineFinding struct {
	signalID string
	domain   Domain
	sym      string
	line     int
	sev      string
	conf     string
	detail   string
	action   string
}

// inspectGenericPipelineExtras emits universal, language-agnostic signals for:
//   - SigPipeMultiSourceMetricDrift: silently merging/coalescing metrics across primary+secondary
//     external sources without unit/scale normalization or drift reconciliation logging.
//   - SigPipeLateOutOfOrderData: silently dropping events older than watermark/cutoff without
//     allowed_lateness, side_output, DLQ, or backfill/reprocess handling.
func inspectGenericPipelineExtras(
	sym string,
	startLine int,
	bodyLines []string,
	bodyLow string,
	emit func(genericPipelineFinding),
) {
	if multiSrcPairRe.MatchString(bodyLow) && multiSrcMergeRe.MatchString(bodyLow) &&
		hasMultiSourceNumericContext(bodyLow, bodyLines) && !hasAnySubstring(bodyLow, multiSrcReconcileKeywords) {
		hitLine := findMultiSourceDriftLine(startLine, bodyLines)
		emit(genericPipelineFinding{
			signalID: SigPipeMultiSourceMetricDrift, domain: DomainDataPipeline, sym: sym, line: hitLine,
			sev: "audit_required", conf: "high",
			detail: "metrics from multiple external sources are merged/coalesced silently without unit/scale normalization or drift reconciliation",
			action: "Normalize units and semantic definitions across sources, tag provenance, and log/alert cross-source drift beyond tolerance.",
		})
	}

	if !hasAnySubstring(bodyLow, lateEventHandlingTokens) {
		if ln := findSilentLateDropLine(startLine, bodyLines); ln > 0 {
			emit(genericPipelineFinding{
				signalID: SigPipeLateOutOfOrderData, domain: DomainDataPipeline, sym: sym, line: ln,
				sev: "audit_required", conf: "high",
				detail: "late/out-of-order event older than watermark is silently dropped without allowed-lateness window, DLQ, or backfill route",
				action: "Define an explicit allowed-lateness window and route late records to a side output, DLQ, or reconciliation backfill.",
			})
		}
	}
}
