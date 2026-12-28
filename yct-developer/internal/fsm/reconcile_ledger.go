package fsm

import (
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

type codeTransitionEntry struct {
	card        tokenize.CardV2
	requireHigh bool
}

type codeTransitionKey struct {
	cardID string
	fp     string
}

type codeTransitionMatcher struct {
	byFingerprint map[string][]codeTransitionEntry
}

func newCodeTransitionMatcher(cards []tokenize.CardV2) codeTransitionMatcher {
	byFP := make(map[string][]codeTransitionEntry)
	seen := make(map[codeTransitionKey]int)
	for _, c := range cards {
		indexCardCodeTransitions(c, byFP, seen)
	}
	return codeTransitionMatcher{byFingerprint: byFP}
}

func indexCardCodeTransitions(c tokenize.CardV2, byFP map[string][]codeTransitionEntry, seen map[codeTransitionKey]int) {
	if c.Status != "active" || c.Activation == nil {
		return
	}
	for _, spec := range c.Activation.TriggerSpecs {
		if spec.Kind != "code_transition" || spec.ResponseMode != "arm_obligation" {
			continue
		}
		indexTriggerSpecFingerprints(c, spec, byFP, seen)
	}
}

func indexTriggerSpecFingerprints(c tokenize.CardV2, spec tokenize.TriggerSpecV2, byFP map[string][]codeTransitionEntry, seen map[codeTransitionKey]int) {
	reqHigh := spec.MinConfidence == "high"
	for _, fp := range spec.Fingerprints {
		key := codeTransitionKey{cardID: c.CardID, fp: fp}
		if idx, ok := seen[key]; ok {
			if !reqHigh {
				byFP[fp][idx].requireHigh = false
			}
			continue
		}
		seen[key] = len(byFP[fp])
		byFP[fp] = append(byFP[fp], codeTransitionEntry{
			card:        c,
			requireHigh: reqHigh,
		})
	}
}

func (m codeTransitionMatcher) match(site SiteObservationV2) []tokenize.CardV2 {
	entries := m.byFingerprint[site.Fingerprint]
	if len(entries) == 0 {
		return nil
	}
	var out []tokenize.CardV2
	for _, entry := range entries {
		if entry.requireHigh && site.Confidence != "high" {
			continue
		}
		out = append(out, entry.card)
	}
	return out
}

func cardMatchesCodeTransition(c tokenize.CardV2, site SiteObservationV2) bool {
	if c.Status != "active" || c.Activation == nil {
		return false
	}
	for _, spec := range c.Activation.TriggerSpecs {
		if spec.Kind != "code_transition" || spec.ResponseMode != "arm_obligation" {
			continue
		}
		if !containsStr(spec.Fingerprints, site.Fingerprint) {
			continue
		}
		if spec.MinConfidence == "high" && site.Confidence != "high" {
			continue
		}
		return true
	}
	return false
}

func matchCardsForCodeTransition(cards []tokenize.CardV2, site SiteObservationV2) []tokenize.CardV2 {
	var out []tokenize.CardV2
	for _, c := range cards {
		if cardMatchesCodeTransition(c, site) {
			out = append(out, c)
		}
	}
	return out
}

type ruleInstanceKey struct {
	entityID string
	scopeKey string
}

type ruleInstanceUpsert struct {
	EntityType       string
	EntityID         string
	ScopeKey         string
	ObligationStatus string
	DisplayState     string
	ResolvedReason   *string
}

type ruleInstanceLedger struct {
	state *SessionStateV2
	index map[ruleInstanceKey]int
}

func newRuleInstanceLedger(st *SessionStateV2) *ruleInstanceLedger {
	idx := make(map[ruleInstanceKey]int, len(st.RuleInstances))
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		idx[ruleInstanceKey{entityID: inst.EntityID, scopeKey: inst.ScopeKey}] = i
	}
	return &ruleInstanceLedger{state: st, index: idx}
}

func (l *ruleInstanceLedger) lookup(entityID, scopeKey string) (*RuleInstanceV2, bool) {
	i, ok := l.index[ruleInstanceKey{entityID: entityID, scopeKey: scopeKey}]
	if !ok {
		return nil, false
	}
	return &l.state.RuleInstances[i], true
}

func (l *ruleInstanceLedger) upsert(in ruleInstanceUpsert) *RuleInstanceV2 {
	now := time.Now().UTC().Format(time.RFC3339)
	if inst, ok := l.lookup(in.EntityID, in.ScopeKey); ok {
		return applyRuleInstanceUpsert(inst, in, now)
	}
	l.index[ruleInstanceKey{entityID: in.EntityID, scopeKey: in.ScopeKey}] = len(l.state.RuleInstances)
	return appendRuleInstance(l.state, in, now)
}

func (l *ruleInstanceLedger) recordSuppressed(entityType, entityID, scopeKey string) {
	if inst, ok := l.lookup(entityID, scopeKey); ok {
		inst.DisplaySuppressedCount++
		return
	}
	l.index[ruleInstanceKey{entityID: entityID, scopeKey: scopeKey}] = len(l.state.RuleInstances)
	appendDisplaySuppressed(l.state, entityType, entityID, scopeKey)
}

func applyRuleInstanceUpsert(inst *RuleInstanceV2, in ruleInstanceUpsert, now string) *RuleInstanceV2 {
	wasFired := inst.DisplayState == "FIRED"
	// ARMED can upgrade to open_required, but never downgrade an open_required back to armed/none.
	if inst.ObligationStatus != "open_required" || in.ObligationStatus == "resolved" {
		inst.ObligationStatus = in.ObligationStatus
	}
	inst.DisplayState = in.DisplayState
	if in.DisplayState == "FIRED" && !wasFired {
		inst.FiredCount++
		inst.AutoResolvedReason = nil
	}
	inst.LastTransitionAt = now
	if in.ResolvedReason != nil {
		inst.AutoResolvedReason = in.ResolvedReason
	}
	return inst
}

func appendRuleInstance(st *SessionStateV2, in ruleInstanceUpsert, now string) *RuleInstanceV2 {
	fired := 0
	if in.DisplayState == "FIRED" {
		fired = 1
	}
	st.RuleInstances = append(st.RuleInstances, RuleInstanceV2{
		EntityType:             in.EntityType,
		EntityID:               in.EntityID,
		ScopeKey:               in.ScopeKey,
		ObligationStatus:       in.ObligationStatus,
		DisplayState:           in.DisplayState,
		FiredCount:             fired,
		DisplaySuppressedCount: 0,
		LastTransitionAt:       now,
		AutoResolvedReason:     in.ResolvedReason,
	})
	return &st.RuleInstances[len(st.RuleInstances)-1]
}

func appendDisplaySuppressed(st *SessionStateV2, entityType, entityID, scopeKey string) {
	st.RuleInstances = append(st.RuleInstances, RuleInstanceV2{
		EntityType:             entityType,
		EntityID:               entityID,
		ScopeKey:               scopeKey,
		ObligationStatus:       "none",
		DisplayState:           "FIRED",
		FiredCount:             0,
		DisplaySuppressedCount: 1,
		LastTransitionAt:       time.Now().UTC().Format(time.RFC3339),
	})
}

func upsertRuleInstance(st *SessionStateV2, in ruleInstanceUpsert) *RuleInstanceV2 {
	now := time.Now().UTC().Format(time.RFC3339)
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		if inst.EntityID == in.EntityID && inst.ScopeKey == in.ScopeKey {
			return applyRuleInstanceUpsert(inst, in, now)
		}
	}
	return appendRuleInstance(st, in, now)
}

func recordDisplaySuppressed(st *SessionStateV2, entityType, entityID, scopeKey string) {
	for i := range st.RuleInstances {
		if st.RuleInstances[i].EntityID == entityID && st.RuleInstances[i].ScopeKey == scopeKey {
			st.RuleInstances[i].DisplaySuppressedCount++
			return
		}
	}
	appendDisplaySuppressed(st, entityType, entityID, scopeKey)
}
