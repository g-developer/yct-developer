package crosslang

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/p3bindings"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

// TrackBAnchorObligation enforces Track B mandatory source/config anchor evidence closure
// whenever an active card binds to a HighLevelSignal.
type TrackBAnchorObligation struct {
	ObligationID      string   `json:"obligation_id"`
	CardID            string   `json:"card_id"`
	PredicateID       string   `json:"predicate_id,omitempty"`
	PredicateVersion  int      `json:"predicate_version,omitempty"`
	CardTitle         string   `json:"card_title"`
	CardStack         string   `json:"card_stack"`
	SignalID          string   `json:"signal_id"`
	Domain            Domain   `json:"domain"`
	Severity          string   `json:"severity"`
	Anchor            string   `json:"anchor"` // exact file:func_or_section:line
	File              string   `json:"file"`
	SectionOrSymbol   string   `json:"section_or_symbol"`
	LineStart         int      `json:"line_start"`
	LineEnd           int      `json:"line_end"`
	EvidenceSnippet   string   `json:"evidence_snippet"`
	FalsifierQuestion string   `json:"falsifier_question"`
	RequiredVerdicts  []string `json:"required_verdicts"` // ["SAFE", "VIOLATED", "DEFERRED"]
}

// AnchorVerdict enumerates the mandatory Track B closure states for cross-language high-level obligations.
type AnchorVerdict string

const (
	VerdictSafe     AnchorVerdict = "SAFE"
	VerdictViolated AnchorVerdict = "VIOLATED"
	VerdictDeferred AnchorVerdict = "DEFERRED"
)

// AnchorObligationResolution captures a grounded review closure for one TrackBAnchorObligation.
type AnchorObligationResolution struct {
	ObligationID        string        `json:"obligation_id"`
	Verdict             AnchorVerdict `json:"verdict"` // SAFE | VIOLATED | DEFERRED
	EvidenceFile        string        `json:"evidence_file,omitempty"`
	EvidenceLine        int           `json:"evidence_line,omitempty"`
	EvidenceQuote       string        `json:"evidence_quote,omitempty"`
	Rationale           string        `json:"rationale,omitempty"`
	MinimalRefactorPlan string        `json:"minimal_refactor_plan,omitempty"`
	DeferReason         string        `json:"defer_reason,omitempty"`
	OwnerOrTicket       string        `json:"owner_or_ticket,omitempty"`
}

// AnchorClosureValidation summarizes Track B anchor evidence closure validation.
type AnchorClosureValidation struct {
	Passed     bool     `json:"passed"`
	Resolved   int      `json:"resolved"`
	SafeCount  int      `json:"safe_count"`
	Violated   int      `json:"violated_count"`
	Deferred   int      `json:"deferred_count"`
	MissingIDs []string `json:"missing_ids,omitempty"`
	Errors     []string `json:"errors,omitempty"`
}

func indexAnchorResolutions(obligations []TrackBAnchorObligation, resolutions []AnchorObligationResolution, res *AnchorClosureValidation) map[string]AnchorObligationResolution {
	byID := make(map[string]AnchorObligationResolution, len(resolutions))
	for _, r := range resolutions {
		if r.ObligationID == "" {
			res.Errors = append(res.Errors, "resolution with empty obligation_id")
			continue
		}
		if _, dup := byID[r.ObligationID]; dup {
			res.Errors = append(res.Errors, "duplicate resolution for obligation "+strconv.Quote(r.ObligationID))
			continue
		}
		byID[r.ObligationID] = r
	}
	known := make(map[string]bool, len(obligations))
	for _, ob := range obligations {
		known[ob.ObligationID] = true
	}
	for id := range byID {
		if !known[id] {
			res.Errors = append(res.Errors, "unknown obligation_id "+strconv.Quote(id))
		}
	}
	return byID
}

func verifyAnchorQuoteOnDisk(repoRoot string, ob TrackBAnchorObligation, r AnchorObligationResolution, res *AnchorClosureValidation) {
	if strings.TrimSpace(r.EvidenceFile) == "" || r.EvidenceLine <= 0 || len(strings.TrimSpace(r.EvidenceQuote)) < 4 {
		res.Errors = append(res.Errors, fmt.Sprintf("obligation %s: evidence_file, evidence_line (>0), and evidence_quote (>=4 chars) are required", ob.ObligationID))
		return
	}
	rel, raw, err := ReadWorkspaceFile(repoRoot, r.EvidenceFile)
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("obligation %s: evidence unreadable: %v", ob.ObligationID, err))
		return
	}
	if rel != filepath.ToSlash(filepath.Clean(ob.File)) {
		res.Errors = append(res.Errors, fmt.Sprintf("obligation %s: evidence must reference reviewed file %s", ob.ObligationID, ob.File))
		return
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	end := max(ob.LineEnd, ob.LineStart)
	if r.EvidenceLine < ob.LineStart || r.EvidenceLine > end || r.EvidenceLine > len(lines) ||
		!strings.Contains(lines[r.EvidenceLine-1], strings.TrimSpace(r.EvidenceQuote)) {
		res.Errors = append(res.Errors, fmt.Sprintf("obligation %s: evidence_quote must locate a real source line within %s", ob.ObligationID, ob.Anchor))
	}
}

func validateSingleObligationResolution(repoRoot string, ob TrackBAnchorObligation, r AnchorObligationResolution, res *AnchorClosureValidation) {
	before := len(res.Errors)
	switch r.Verdict {
	case VerdictSafe:
		verifyAnchorQuoteOnDisk(repoRoot, ob, r, res)
		if len([]rune(strings.TrimSpace(r.Rationale))) < 12 {
			res.Errors = append(res.Errors, "obligation "+ob.ObligationID+" (SAFE): rationale must be substantive (>=12 chars)")
		}
		res.SafeCount++
	case VerdictViolated:
		verifyAnchorQuoteOnDisk(repoRoot, ob, r, res)
		if len([]rune(strings.TrimSpace(r.MinimalRefactorPlan))) < 15 {
			res.Errors = append(res.Errors, "obligation "+ob.ObligationID+" (VIOLATED): minimal_refactor_plan is required (>=15 chars)")
		}
		res.Violated++
	case VerdictDeferred:
		verifyAnchorQuoteOnDisk(repoRoot, ob, r, res)
		if len([]rune(strings.TrimSpace(r.DeferReason))) < 10 || strings.TrimSpace(r.OwnerOrTicket) == "" {
			res.Errors = append(res.Errors, "obligation "+ob.ObligationID+" (DEFERRED): defer_reason (>=10 chars) and owner_or_ticket are required")
		}
		res.Deferred++
	default:
		res.Errors = append(res.Errors, "obligation "+ob.ObligationID+": invalid verdict "+strconv.Quote(string(r.Verdict))+" (want SAFE|VIOLATED|DEFERRED)")
	}
	if len(res.Errors) == before && r.Verdict != VerdictDeferred {
		res.Resolved++
	} else {
		res.MissingIDs = append(res.MissingIDs, ob.ObligationID)
	}
}

// ValidateAnchorResolutions strictly enforces Track B mandatory anchor evidence closure:
//   - Every obligation must be closed as SAFE, VIOLATED, or DEFERRED (no missing obligations).
//   - SAFE requires a real grounded source/config evidence line verified against disk + substantive rationale.
//   - VIOLATED requires a grounded source/config evidence line + minimal_refactor_plan (>= 15 chars).
//   - DEFERRED requires grounded evidence, defer_reason and owner_or_ticket; it remains unresolved.
func ValidateAnchorResolutions(repoRoot string, obligations []TrackBAnchorObligation, resolutions []AnchorObligationResolution) AnchorClosureValidation {
	res := AnchorClosureValidation{Passed: true}
	byID := indexAnchorResolutions(obligations, resolutions, &res)
	if strings.TrimSpace(repoRoot) == "" {
		res.Errors = append(res.Errors, "workspace root is required for evidence validation")
	}
	for _, ob := range obligations {
		r, ok := byID[ob.ObligationID]
		if !ok {
			res.MissingIDs = append(res.MissingIDs, ob.ObligationID)
			res.Errors = append(res.Errors, "missing resolution for obligation "+ob.ObligationID+" ("+ob.CardID+" @ "+ob.Anchor+")")
			continue
		}
		validateSingleObligationResolution(repoRoot, ob, r, &res)
	}
	if len(res.Errors) > 0 || len(res.MissingIDs) > 0 {
		res.Passed = false
	}
	return res
}

func extractComplexityValue(detail string) int {
	const marker = "complexity "
	i := strings.Index(detail, marker)
	if i < 0 {
		return 0
	}
	value := 0
	for j := i + len(marker); j < len(detail) && detail[j] >= '0' && detail[j] <= '9'; j++ {
		value = value*10 + int(detail[j]-'0')
	}
	return value
}

func legacyComplexityCard(s HighLevelSignal) string {
	if strings.Contains(s.Detail, "folded arch_overlong_function") {
		return "card.refactoring.break_god_object_with_guard_tests"
	}
	value := extractComplexityValue(s.Detail)
	if value == 0 {
		return "card.refactoring.dependency_hygiene_and_minimal_surface"
	}
	if value <= 13 {
		return "card.refactoring.strategy_state_over_branch_chains"
	}
	if value <= 19 {
		return "card.refactoring.dependency_hygiene_and_minimal_surface"
	}
	if value <= 29 {
		return "card.refactoring.break_god_object_with_guard_tests"
	}
	return "card.refactoring.dependency_hygiene_and_minimal_surface"
}

var legacyStaticCardMap = map[string]string{
	SigArchOverlongFunction:   "card.refactoring.break_god_object_with_guard_tests",
	SigArchExcessiveFanOut:    "card.refactoring.dependency_hygiene_and_minimal_surface",
	SigArchLargeBranchChain:   "card.refactoring.strategy_state_over_branch_chains",
	SigArchPackageFileBloat:   "card.refactoring.break_god_object_with_guard_tests",
	SigArchNestedModuleLayout: "card.refactoring.dependency_hygiene_and_minimal_surface",
}

func legacyCardForSignal(s HighLevelSignal) string {
	if card, ok := legacyStaticCardMap[s.SignalID]; ok {
		return card
	}
	if s.SignalID == SigArchHighCyclomaticComplexity {
		return legacyComplexityCard(s)
	}
	return ""
}

func indexActiveCards(cards []tokenize.CardV2) (map[string][]tokenize.CardV2, map[string]tokenize.CardV2) {
	bySignal := make(map[string][]tokenize.CardV2)
	byCardID := make(map[string]tokenize.CardV2, len(cards))
	for _, c := range cards {
		if c.Status != "active" {
			continue
		}
		byCardID[c.CardID] = c
		for _, sig := range c.CrossLangSignals {
			bySignal[sig] = append(bySignal[sig], c)
		}
	}
	return bySignal, byCardID
}

func appendTrackBObligation(
	s HighLevelSignal,
	c tokenize.CardV2,
	binding *p3bindings.Binding,
	seen map[string]bool,
	obs *[]TrackBAnchorObligation,
) {
	keyBytes, err := json.Marshal([]string{c.CardID, s.SignalID, s.Anchor()})
	if err != nil {
		keyBytes = []byte(c.CardID + "\x00" + s.SignalID + "\x00" + s.Anchor())
	}
	key := string(keyBytes)
	if seen[key] {
		return
	}
	seen[key] = true
	sev := s.Severity
	if sev == "" {
		sev = c.SeverityHint
	}
	ob := TrackBAnchorObligation{
		ObligationID:      fmt.Sprintf("ob_%x", sha256.Sum256(keyBytes)),
		CardID:            c.CardID,
		CardTitle:         c.Title,
		CardStack:         c.Stack,
		SignalID:          s.SignalID,
		Domain:            s.Domain,
		Severity:          sev,
		Anchor:            s.Anchor(),
		File:              s.File,
		SectionOrSymbol:   s.SectionOrSymbol,
		LineStart:         s.LineStart,
		LineEnd:           s.LineEnd,
		EvidenceSnippet:   s.Snippet,
		FalsifierQuestion: c.FalsifierQuestion,
		RequiredVerdicts:  []string{"SAFE", "VIOLATED", "DEFERRED"},
	}
	if binding != nil {
		ob.PredicateID = binding.Predicate
		ob.PredicateVersion = binding.Version
	}
	*obs = append(*obs, ob)
}

func bindTypedSignalObligations(
	s HighLevelSignal,
	byCardID map[string]tokenize.CardV2,
	seen map[string]bool,
	obs *[]TrackBAnchorObligation,
) bool {
	matchedTyped := false
	for _, binding := range p3bindings.Lookup(s.SignalID, s.Capability) {
		c, ok := byCardID[binding.Card]
		if !ok || (c.Stack != "lang_agnostic" && c.Stack != s.AdapterKind) {
			continue
		}
		matchedTyped = true
		appendTrackBObligation(s, c, &binding, seen, obs)
	}
	return matchedTyped
}

func bindSingleSignalObligations(
	s HighLevelSignal,
	bySignal map[string][]tokenize.CardV2,
	byCardID map[string]tokenize.CardV2,
	seen map[string]bool,
	obs *[]TrackBAnchorObligation,
) {
	if bindTypedSignalObligations(s, byCardID, seen, obs) {
		return
	}
	if override := legacyCardForSignal(s); override != "" {
		if c, ok := byCardID[override]; ok && (c.Stack == "lang_agnostic" || c.Stack == s.AdapterKind) {
			appendTrackBObligation(s, c, nil, seen, obs)
			return
		}
	}
	for _, c := range bySignal[s.SignalID] {
		if c.Stack == "lang_agnostic" || c.Stack == s.AdapterKind {
			appendTrackBObligation(s, c, nil, seen, obs)
		}
	}
}

// BindSignalsToLangAgnosticCards maps a signal to the most specific active card.
// Phase 3 runtime bindings are selected by (legacy signal, capability) first;
// the snapshot CrossLangSignals index remains the compatibility path for legacy
// signals that do not carry a typed capability.
func BindSignalsToLangAgnosticCards(signals []HighLevelSignal, cards []tokenize.CardV2) []TrackBAnchorObligation {
	bySignal, byCardID := indexActiveCards(cards)
	var obs []TrackBAnchorObligation
	seen := make(map[string]bool, len(signals))
	for _, s := range signals {
		bindSingleSignalObligations(s, bySignal, byCardID, seen, &obs)
	}
	return obs
}
