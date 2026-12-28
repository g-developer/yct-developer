package fsm

import (
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

// SyncOpenRequiredCount mechanically derives StopGuard.OpenRequiredCount from RuleInstances
// (single ledger invariant — never maintains a divergent second obligations list).
func (st *SessionStateV2) SyncOpenRequiredCount() int {
	cnt := 0
	for _, inst := range st.RuleInstances {
		if inst.ObligationStatus == "open_required" {
			cnt++
		}
	}
	st.StopGuard.OpenRequiredCount = cnt
	return cnt
}

// OpenRequiredInstances returns all active rule instances with obligation_status == "open_required".
func (st *SessionStateV2) OpenRequiredInstances() []RuleInstanceV2 {
	var out []RuleInstanceV2
	for _, inst := range st.RuleInstances {
		if inst.ObligationStatus == "open_required" {
			out = append(out, inst)
		}
	}
	return out
}

// TotalBlock returns the count of hard-blocking (severity=block) open obligations across Track A & Track B.
func (s TieredObligationSummary) TotalBlock() int {
	return s.BlockTrackA + s.BlockTrackB
}

// TotalAuditRequired returns the count of unreviewed audit_required open obligations across Track A & Track B.
func (s TieredObligationSummary) TotalAuditRequired() int {
	return s.AuditRequiredTrackA + s.AuditRequiredTrackB
}

// TotalEnforceable returns the number of open obligations that must block Stop under stop_mode=enforce.
// Advisory obligations NEVER block. Grounded DEFERRED obligations only pass when allowDeferred == true.
func (s TieredObligationSummary) TotalEnforceable(allowDeferred bool) int {
	n := s.BlockTrackA + s.BlockTrackB + s.AuditRequiredTrackA + s.AuditRequiredTrackB
	if !allowDeferred {
		n += s.DeferredTrackB
	}
	return n
}

func hasBlockCodeTransitionSpec(card tokenize.CardV2) bool {
	if card.Activation == nil {
		return false
	}
	for _, spec := range card.Activation.TriggerSpecs {
		if spec.Kind == "code_transition" && spec.ResponseMode == "arm_obligation" && (spec.TrackARuleID != "" || spec.PolicyRuleRef != "") {
			return true
		}
	}
	return false
}

// SummarizeOpenTiers classifies every open_required obligation in st.RuleInstances into
// block / audit_required / deferred / advisory tiers across Go/Java/Python/TS/Infra and Track A/Track B.
func (st *SessionStateV2) SummarizeOpenTiers(cards []tokenize.CardV2) TieredObligationSummary {
	cardByID, blockCardFallback := indexTierCards(cards)
	siteByScope := indexFingerprintSites(st.FileFingerprints)

	var sum TieredObligationSummary
	for _, inst := range st.RuleInstances {
		if inst.ObligationStatus != "open_required" {
			continue
		}
		if strings.HasPrefix(inst.ScopeKey, "track_b:") {
			classifyTrackBOpenTier(&sum, inst)
			continue
		}
		classifyTrackAOpenTier(&sum, inst, cardByID, blockCardFallback, siteByScope)
	}
	return sum
}

func indexTierCards(cards []tokenize.CardV2) (map[string]tokenize.CardV2, map[string]bool) {
	cardByID := make(map[string]tokenize.CardV2, len(cards))
	blockCardFallback := make(map[string]bool, len(cards))
	for _, c := range cards {
		cardByID[c.CardID] = c
		if strings.EqualFold(c.SeverityHint, "block") && hasBlockCodeTransitionSpec(c) {
			blockCardFallback[c.CardID] = true
		}
	}
	return cardByID, blockCardFallback
}

func indexFingerprintSites(fileFingerprints map[string]FileFingerprintStateV2) map[string]SiteObservationV2 {
	siteByScope := make(map[string]SiteObservationV2)
	for _, file := range fileFingerprints {
		for _, site := range file.Sites {
			siteByScope[SiteScopeKey(site)] = site
		}
	}
	return siteByScope
}

func classifyTrackBOpenTier(sum *TieredObligationSummary, inst RuleInstanceV2) {
	switch strings.ToLower(strings.TrimSpace(inst.TrackBSeverity)) {
	case "block":
		sum.BlockTrackB++
	case "advisory":
		sum.AdvisoryTrackB++
	default:
		if inst.TrackBVerdict == "DEFERRED" && strings.TrimSpace(inst.TrackBOwner) != "" && strings.TrimSpace(inst.TrackBEvidence) != "" {
			sum.DeferredTrackB++
		} else {
			sum.AuditRequiredTrackB++
		}
	}
}

func classifyTrackAOpenTier(
	sum *TieredObligationSummary,
	inst RuleInstanceV2,
	cardByID map[string]tokenize.CardV2,
	blockCardFallback map[string]bool,
	siteByScope map[string]SiteObservationV2,
) {
	card, hasCard := cardByID[inst.EntityID]
	site, hasSite := siteByScope[inst.ScopeKey]
	if hasCard && hasSite && cardCanBlockSite(card, site) {
		sum.BlockTrackA++
		return
	}
	if hasCard && strings.EqualFold(card.SeverityHint, "advisory") {
		sum.AdvisoryTrackA++
		return
	}
	if hasCard && blockCardFallback[card.CardID] {
		sum.BlockTrackA++
		return
	}
	sum.AuditRequiredTrackA++
}

// BlockingRequiredCount returns the number of hard-blocking (severity=block) open obligations across Track A & Track B.
func (st *SessionStateV2) BlockingRequiredCount(cards []tokenize.CardV2) int {
	return st.SummarizeOpenTiers(cards).TotalBlock()
}

// CooldownKey builds the context-scoped cooldown key `<context_id>|<entity_id>|<scope_key>`.
func CooldownKey(contextID, entityID, scopeKey string) string {
	return contextID + "|" + entityID + "|" + scopeKey
}

// EnqueueSameTurnInjection adds a same-turn at-most-once pending injection if event_dedup_key
// has not already been enqueued or emitted. Never allows raw prompt/stderr secrets into payload.
func (st *SessionStateV2) EnqueueSameTurnInjection(item PendingInjectionV2) bool {
	item.SameTurnOnly = true
	item.CreatedAtTurn = st.TurnIndex
	item.ValidTurn = st.TurnIndex
	item.DeliveryState = "enqueued"
	item.HostConsumption = "unknown"
	item.EmittedAtStep = nil

	for _, existing := range st.PendingInjections {
		if existing.EventDedupKey == item.EventDedupKey {
			return false
		}
	}
	st.PendingInjections = append(st.PendingInjections, item)
	return true
}

// DequeueSameTurnInjections atomically transitions all eligible enqueued items for st.TurnIndex
// to `emitted_to_stdout` (at-most-once!) and marks any items from older turns as `dropped_turn_ended`.
func (st *SessionStateV2) DequeueSameTurnInjections(stepIdx *int) []PendingInjectionV2 {
	var emitted []PendingInjectionV2
	for i := range st.PendingInjections {
		p := &st.PendingInjections[i]
		if p.DeliveryState != "enqueued" {
			continue
		}
		if p.ValidTurn != st.TurnIndex || !p.SameTurnOnly {
			p.DeliveryState = "dropped_turn_ended"
			continue
		}
		if strings.TrimSpace(p.PayloadMarkdown) == "" && !p.TrackBNotice {
			p.DeliveryState = "dropped_invalid_output"
			continue
		}
		p.DeliveryState = "emitted_to_stdout"
		p.HostConsumption = "unknown"
		p.EmittedAtStep = stepIdx
		emitted = append(emitted, *p)
	}
	return emitted
}

// DropUnemittedTurnInjections marks any remaining `enqueued` items as `dropped_turn_ended`
// (called on Stop, ContextCompact, or turn advance so queued hints NEVER cross turns).
func (st *SessionStateV2) DropUnemittedTurnInjections() int {
	dropped := 0
	for i := range st.PendingInjections {
		if st.PendingInjections[i].DeliveryState == "enqueued" {
			st.PendingInjections[i].DeliveryState = "dropped_turn_ended"
			dropped++
		}
	}
	return dropped
}

// MarkInjectionDroppedInvalid marks a specific injection as `dropped_invalid_output` when host
// serialization or output validation fails, preserving truthful delivery loss accounting.
func (st *SessionStateV2) MarkInjectionDroppedInvalid(injectionID string) {
	for i := range st.PendingInjections {
		if st.PendingInjections[i].InjectionID == injectionID {
			st.PendingInjections[i].DeliveryState = "dropped_invalid_output"
			return
		}
	}
}

func normalizeSessionMaps(st *SessionStateV2) {
	if st.ActiveScenes == nil {
		st.ActiveScenes = []string{}
	}
	if st.RuleInstances == nil {
		st.RuleInstances = []RuleInstanceV2{}
	}
	if st.FileFingerprints == nil {
		st.FileFingerprints = map[string]FileFingerprintStateV2{}
	}
	if st.PendingInjections == nil {
		st.PendingInjections = []PendingInjectionV2{}
	}
	if st.CooldownRegistry == nil {
		st.CooldownRegistry = map[string]CooldownEntryV2{}
	}
	if st.RepoProfile.Languages == nil {
		st.RepoProfile.Languages = []string{}
	}
	if st.RepoProfile.Frameworks == nil {
		st.RepoProfile.Frameworks = []string{}
	}
	if st.RepoProfile.Datastores == nil {
		st.RepoProfile.Datastores = []string{}
	}
}
