package crosslang

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

// PopulateCanonicalMeta annotates a HighLevelSignal with its single-source CanonicalFamily
// and deterministic DedupKey when its SignalID participates in a unified rule family.
func PopulateCanonicalMeta(s *HighLevelSignal) {
	if s == nil {
		return
	}
	spec, ok := policy.CanonicalFamilyForSignal(s.SignalID)
	if !ok {
		return
	}
	s.CanonicalFamily = string(spec.Family)
	s.DedupKey = policy.BuildCanonicalDedupKey(spec.Family, s.File, s.SectionOrSymbol, s.LineStart, spec.SymbolScoped)
}

func signalSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "block":
		return 3
	case "audit_required", "warn":
		return 2
	case "advisory":
		return 1
	default:
		return 0
	}
}

func signalConfidenceRank(conf string) int {
	switch strings.ToLower(strings.TrimSpace(conf)) {
	case "high":
		return 2
	case "medium":
		return 1
	default:
		return 0
	}
}

func hasGoNetOrConcurrencyEvidence(s HighLevelSignal) bool {
	return s.GoPool != nil || s.GoDBPoolContract != nil || s.GoLockOrderCycle != nil ||
		s.GoArchitectureBoundary != nil || s.GoTimeoutInversion != nil ||
		s.GoDownstreamBulkhead != nil || s.GoCircuitBreaker != nil ||
		s.GoRetryAmplification != nil
}

func hasGoTypedEvidence(s HighLevelSignal) bool {
	return hasGoNetOrConcurrencyEvidence(s) || s.GoPipeline != nil || s.GoHotLoop != nil || s.GoHTTPTransport != nil || s.GoResource != nil
}

// signalEvidenceRank prefers signals carrying typed structural proof over plain heuristic alerts.
func signalEvidenceRank(s HighLevelSignal) int {
	if hasGoTypedEvidence(s) || s.K8sPreStopGrace != nil || s.ComposeStopSignal != nil || len(s.LockOrder) > 0 {
		return 2
	}
	if s.Capability != "" {
		return 1
	}
	return 0
}

// signalPrecedence reports whether candidate should be the primary representative over current.
func signalPrecedence(candidate, current HighLevelSignal) bool {
	if r1, r2 := signalSeverityRank(candidate.Severity), signalSeverityRank(current.Severity); r1 != r2 {
		return r1 > r2
	}
	if e1, e2 := signalEvidenceRank(candidate), signalEvidenceRank(current); e1 != e2 {
		return e1 > e2
	}
	if c1, c2 := signalConfidenceRank(candidate.Confidence), signalConfidenceRank(current.Confidence); c1 != c2 {
		return c1 > c2
	}
	if candidate.SignalID != current.SignalID {
		return candidate.SignalID < current.SignalID
	}
	return candidate.LineStart < current.LineStart
}

type signalDedupBucket struct {
	primary HighLevelSignal
	folded  []HighLevelSignal
}

func signalBaseDedupKey(s HighLevelSignal) string {
	return s.SignalID + "|" + s.File + "|" + s.SectionOrSymbol + "|" + strconv.Itoa(s.LineStart)
}

func signalBucketKey(s HighLevelSignal, basePreferredCap map[string]string) string {
	if s.CanonicalFamily == string(policy.FamilyFunctionComplexity) && s.DedupKey != "" {
		return "family|" + s.DedupKey
	}
	capKey := s.Capability
	if capKey == "" {
		if preferred, ok := basePreferredCap[signalBaseDedupKey(s)]; ok {
			capKey = preferred
		}
	}
	return "exact|" + s.SignalID + "|" + capKey + "|" + s.File + "|" + s.SectionOrSymbol + "|" + strconv.Itoa(s.LineStart)
}

func collectPreferredCapabilities(signals []HighLevelSignal) map[string]string {
	preferred := make(map[string]string, len(signals))
	for _, raw := range signals {
		if raw.Capability == "" {
			continue
		}
		baseKey := signalBaseDedupKey(raw)
		if _, exists := preferred[baseKey]; !exists {
			preferred[baseKey] = raw.Capability
		}
	}
	return preferred
}

func appendBucketLines(primary *HighLevelSignal, seenLines map[int]bool, f HighLevelSignal) {
	if f.LineStart > 0 && !seenLines[f.LineStart] {
		seenLines[f.LineStart] = true
		primary.Lines = append(primary.Lines, f.LineStart)
	}
	for _, ln := range f.Lines {
		if ln > 0 && !seenLines[ln] {
			seenLines[ln] = true
			primary.Lines = append(primary.Lines, ln)
		}
	}
}

func mergeDedupBucket(b *signalDedupBucket) HighLevelSignal {
	primary := b.primary
	if len(b.folded) == 0 {
		return primary
	}
	seenIDs := make(map[string]bool, len(primary.FoldedSignals)+len(b.folded))
	for _, id := range primary.FoldedSignals {
		seenIDs[id] = true
	}
	seenLines := make(map[int]bool, len(primary.Lines)+len(b.folded))
	for _, ln := range primary.Lines {
		seenLines[ln] = true
	}
	var extraDetails []string
	for _, f := range b.folded {
		appendBucketLines(&primary, seenLines, f)
		if f.SignalID != primary.SignalID && !seenIDs[f.SignalID] {
			seenIDs[f.SignalID] = true
			primary.FoldedSignals = append(primary.FoldedSignals, f.SignalID)
			if f.Detail != "" {
				extraDetails = append(extraDetails, f.SignalID+": "+f.Detail)
			}
		}
		if f.LineEnd > primary.LineEnd {
			primary.LineEnd = f.LineEnd
		}
	}
	if len(primary.Lines) > 0 {
		sort.Ints(primary.Lines)
	}
	sort.Strings(primary.FoldedSignals)
	sort.Strings(extraDetails)
	if len(extraDetails) > 0 {
		primary.Detail = primary.Detail + " [folded " + strings.Join(extraDetails, "; ") + "]"
	}
	return primary
}

// DeduplicateSignals populates canonical metadata and deterministically folds duplicate/stacked
// signals in a single deep-audit pass:
//   - Exact same (signal_id, file, section_or_symbol, line_start) collapses to one.
//   - Same function triggering both `arch_overlong_function` and `arch_high_cyclomatic_complexity`
//     (same `arch.function_complexity` DedupKey) folds into one signal retaining the highest
//     severity, primary evidence anchor, and recording folded signal IDs in FoldedSignals + Detail.
func DeduplicateSignals(signals []HighLevelSignal) []HighLevelSignal {
	if len(signals) == 0 {
		return signals
	}
	basePreferredCap := collectPreferredCapabilities(signals)
	buckets := make(map[string]*signalDedupBucket, len(signals))
	order := make([]string, 0, len(signals))
	for _, raw := range signals {
		s := raw
		PopulateCanonicalMeta(&s)
		key := signalBucketKey(s, basePreferredCap)
		b, exists := buckets[key]
		if !exists {
			buckets[key] = &signalDedupBucket{primary: s}
			order = append(order, key)
			continue
		}
		if signalPrecedence(s, b.primary) {
			b.folded = append(b.folded, b.primary)
			b.primary = s
		} else {
			b.folded = append(b.folded, s)
		}
	}
	out := make([]HighLevelSignal, 0, len(order))
	for _, key := range order {
		out = append(out, mergeDedupBucket(buckets[key]))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].LineStart != out[j].LineStart {
			return out[i].LineStart < out[j].LineStart
		}
		return out[i].SignalID < out[j].SignalID
	})
	return out
}

// TrackAFindingView is a lightweight view of a Track A (`post`) issue for cross-track deduplication
// with Track B (`deep-audit`) signals without introducing package import cycles.
type TrackAFindingView struct {
	RuleID          string `json:"rule_id"`
	CanonicalFamily string `json:"canonical_family,omitempty"`
	DedupKey        string `json:"dedup_key,omitempty"`
	Severity        string `json:"severity"`
	Confidence      string `json:"confidence,omitempty"`
	File            string `json:"file"`
	Line            int    `json:"line"`
	Symbol          string `json:"symbol"`
	Message         string `json:"message"`
	Waived          bool   `json:"waived,omitempty"`
}

// UnifiedFinding represents a single deduplicated finding across Track A (`post`) and Track B (`deep-audit`),
// retaining the highest severity and grounded evidence anchor while recording all contributing rules/signals.
type UnifiedFinding struct {
	CanonicalFamily string   `json:"canonical_family,omitempty"`
	DedupKey        string   `json:"dedup_key"`
	Severity        string   `json:"severity"`
	Confidence      string   `json:"confidence,omitempty"`
	File            string   `json:"file"`
	LineStart       int      `json:"line_start"`
	LineEnd         int      `json:"line_end"`
	Symbol          string   `json:"symbol"`
	Anchor          string   `json:"anchor"`
	PrimaryID       string   `json:"primary_id"`
	TrackARules     []string `json:"track_a_rules,omitempty"`
	TrackBSignals   []string `json:"track_b_signals,omitempty"`
	FoldedIDs       []string `json:"folded_ids,omitempty"`
	Detail          string   `json:"detail"`
	Snippet         string   `json:"snippet,omitempty"`
	SuggestedAction string   `json:"suggested_action,omitempty"`
	Waived          bool     `json:"waived,omitempty"`
}

func normCrossTrackPath(p string) string {
	clean := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(strings.TrimSpace(p)), "./"))
	if clean == "." {
		return ""
	}
	return clean
}

func appendUniqueString(sl []string, v string) []string {
	if v == "" {
		return sl
	}
	for _, ex := range sl {
		if ex == v {
			return sl
		}
	}
	return append(sl, v)
}

func buildUnifiedAnchor(file, sym string, start, end int) string {
	if sym == "" {
		sym = "<root>"
	}
	if end > start {
		return file + ":" + sym + ":" + strconv.Itoa(start) + "-" + strconv.Itoa(end)
	}
	return file + ":" + sym + ":" + strconv.Itoa(start)
}

func mergeTrackBSignal(byKey map[string]*UnifiedFinding, order *[]string, s HighLevelSignal) {
	PopulateCanonicalMeta(&s)
	file := normCrossTrackPath(s.File)
	key := s.DedupKey
	if key == "" {
		key = "track_b|" + s.SignalID + "|" + file + "|" + policy.ShortCanonicalSymbol(s.SectionOrSymbol) + "|" + strconv.Itoa(s.LineStart)
	}
	uf, exists := byKey[key]
	if !exists {
		entry := UnifiedFinding{
			CanonicalFamily: s.CanonicalFamily,
			DedupKey:        key,
			Severity:        s.Severity,
			Confidence:      s.Confidence,
			File:            file,
			LineStart:       s.LineStart,
			LineEnd:         s.LineEnd,
			Symbol:          s.SectionOrSymbol,
			Anchor:          s.Anchor(),
			PrimaryID:       s.SignalID,
			TrackBSignals:   []string{s.SignalID},
			Detail:          s.Detail,
			Snippet:         s.Snippet,
			SuggestedAction: s.SuggestedAction,
		}
		for _, f := range s.FoldedSignals {
			entry.TrackBSignals = appendUniqueString(entry.TrackBSignals, f)
			entry.FoldedIDs = appendUniqueString(entry.FoldedIDs, f)
		}
		byKey[key] = &entry
		*order = append(*order, key)
		return
	}
	uf.TrackBSignals = appendUniqueString(uf.TrackBSignals, s.SignalID)
	for _, f := range s.FoldedSignals {
		uf.TrackBSignals = appendUniqueString(uf.TrackBSignals, f)
	}
	promoteTrackBSignal(uf, s)
}

func promoteTrackBSignal(uf *UnifiedFinding, s HighLevelSignal) {
	if signalSeverityRank(s.Severity) > signalSeverityRank(uf.Severity) {
		uf.FoldedIDs = appendUniqueString(uf.FoldedIDs, uf.PrimaryID)
		uf.Severity = s.Severity
		uf.PrimaryID = s.SignalID
		uf.Detail = s.Detail
		if s.Snippet != "" {
			uf.Snippet = s.Snippet
		}
		if s.SuggestedAction != "" {
			uf.SuggestedAction = s.SuggestedAction
		}
		return
	}
	if s.SignalID != uf.PrimaryID {
		uf.FoldedIDs = appendUniqueString(uf.FoldedIDs, s.SignalID)
	}
}

func trackAFindingKey(a TrackAFindingView, file string) (string, string) {
	fam := a.CanonicalFamily
	key := a.DedupKey
	if fam == "" {
		if spec, ok := policy.CanonicalFamilyForRule(a.RuleID); ok {
			fam = string(spec.Family)
			key = policy.BuildCanonicalDedupKey(spec.Family, file, a.Symbol, a.Line, spec.SymbolScoped)
		}
	}
	if key == "" {
		key = "track_a|" + a.RuleID + "|" + file + "|" + policy.ShortCanonicalSymbol(a.Symbol) + "|" + strconv.Itoa(a.Line)
	}
	return fam, key
}

func mergeTrackAFinding(byKey map[string]*UnifiedFinding, order *[]string, a TrackAFindingView) {
	file := normCrossTrackPath(a.File)
	fam, key := trackAFindingKey(a, file)
	sev := string(policy.Severity(a.Severity).Canonical())
	uf, exists := byKey[key]
	if !exists {
		entry := UnifiedFinding{
			CanonicalFamily: fam,
			DedupKey:        key,
			Severity:        sev,
			Confidence:      a.Confidence,
			File:            file,
			LineStart:       a.Line,
			LineEnd:         a.Line,
			Symbol:          a.Symbol,
			Anchor:          buildUnifiedAnchor(file, a.Symbol, a.Line, a.Line),
			PrimaryID:       a.RuleID,
			TrackARules:     []string{a.RuleID},
			Detail:          a.Message,
			Waived:          a.Waived,
		}
		byKey[key] = &entry
		*order = append(*order, key)
		return
	}
	uf.TrackARules = appendUniqueString(uf.TrackARules, a.RuleID)
	if !a.Waived {
		uf.Waived = false
	}
	promoteTrackAFinding(uf, a, sev)
}

func promoteTrackAFinding(uf *UnifiedFinding, a TrackAFindingView, sev string) {
	// Keep highest severity across both tracks; never downgrade a `block` finding from Track A to `advisory`.
	if signalSeverityRank(sev) > signalSeverityRank(uf.Severity) {
		uf.FoldedIDs = appendUniqueString(uf.FoldedIDs, uf.PrimaryID)
		uf.Severity = sev
		uf.PrimaryID = a.RuleID
		if a.Message != "" && !strings.Contains(uf.Detail, a.Message) {
			uf.Detail = a.Message + " [cross-track " + uf.Detail + "]"
		}
		return
	}
	uf.FoldedIDs = appendUniqueString(uf.FoldedIDs, a.RuleID)
	if a.Message != "" && !strings.Contains(uf.Detail, a.Message) {
		uf.Detail = uf.Detail + " [track_a " + a.RuleID + ": " + a.Message + "]"
	}
}

// MergeTrackAAndTrackB combines Track A (`post`) findings and Track B (`deep-audit`) signals into
// a single noise-free list keyed by the single-source CanonicalRuleFamily + DedupKey:
//   - Findings belonging to the same canonical family at the same file + symbol/line collapse into one
//     entry keeping the maximum severity (`block` > `audit_required` > `advisory`), non-waived status if
//     either track is active, and grounded anchor/snippet evidence.
//   - Findings outside shared canonical families remain intact with unique deterministic keys.
func MergeTrackAAndTrackB(trackA []TrackAFindingView, trackB []HighLevelSignal) []UnifiedFinding {
	dedupB := DeduplicateSignals(trackB)
	byKey := make(map[string]*UnifiedFinding, len(trackA)+len(dedupB))
	order := make([]string, 0, len(trackA)+len(dedupB))
	for _, s := range dedupB {
		mergeTrackBSignal(byKey, &order, s)
	}
	for _, a := range trackA {
		mergeTrackAFinding(byKey, &order, a)
	}
	out := make([]UnifiedFinding, 0, len(order))
	for _, k := range order {
		uf := byKey[k]
		sort.Strings(uf.TrackARules)
		sort.Strings(uf.TrackBSignals)
		sort.Strings(uf.FoldedIDs)
		out = append(out, *uf)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].LineStart != out[j].LineStart {
			return out[i].LineStart < out[j].LineStart
		}
		if out[i].CanonicalFamily != out[j].CanonicalFamily {
			return out[i].CanonicalFamily < out[j].CanonicalFamily
		}
		return out[i].PrimaryID < out[j].PrimaryID
	})
	return out
}
