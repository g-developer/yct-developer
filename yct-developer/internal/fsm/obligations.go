package fsm

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
)

// TrackBObligationRow is the public, evidence-free view of an entry in the session ledger.
type TrackBObligationRow struct {
	ObligationID     string `json:"obligation_id"`
	CardID           string `json:"card_id"`
	PredicateID      string `json:"predicate_id,omitempty"`
	PredicateVersion int    `json:"predicate_version,omitempty"`
	Anchor           string `json:"anchor"`
	Severity         string `json:"severity"`
	Status           string `json:"status"`
	Summary          string `json:"summary"`
	Verdict          string `json:"verdict,omitempty"`
	OwnerOrTicket    string `json:"owner_or_ticket,omitempty"`
	Evidence         string `json:"evidence,omitempty"`
	ResolutionNote   string `json:"resolution_note,omitempty"`
}

// TrackBResolveResult summarizes a session-persisted `obligations --resolve` operation.
type TrackBResolveResult struct {
	Found                  bool                              `json:"found"`
	Passed                 bool                              `json:"passed"`
	Applied                int                               `json:"applied"`
	SafeCount              int                               `json:"safe_count"`
	ViolatedCount          int                               `json:"violated_count"`
	DeferredCount          int                               `json:"deferred_count"`
	RemainingOpenRequired  int                               `json:"remaining_open_required"`
	RemainingBlock         int                               `json:"remaining_block"`
	RemainingAuditRequired int                               `json:"remaining_audit_required"`
	Closure                crosslang.AnchorClosureValidation `json:"closure"`
	Obligations            []TrackBObligationRow             `json:"obligations"`
	Errors                 []string                          `json:"errors,omitempty"`
}

func isTrackBID(id string) bool {
	return len(id) == len("ob_")+64 && strings.HasPrefix(id, "ob_")
}

func trackBScope(scope string) (id, anchor string, ok bool) {
	scope, ok = strings.CutPrefix(scope, "track_b:")
	if !ok {
		return "", "", false
	}
	id, anchor, ok = strings.Cut(scope, "@")
	return id, anchor, ok && id != "" && anchor != ""
}

// ParseTrackBAnchor splits canonical anchor `<file>:<section_or_symbol>:<lineStart>[-<lineEnd>]`.
// Handles colons inside `section_or_symbol` (e.g. `Deployment:web`, `container:app`).
func ParseTrackBAnchor(anchor string) (file, section string, lineStart, lineEnd int, ok bool) {
	firstColon := strings.IndexByte(anchor, ':')
	lastColon := strings.LastIndexByte(anchor, ':')
	if firstColon <= 0 || lastColon <= firstColon || lastColon >= len(anchor)-1 {
		return "", "", 0, 0, false
	}
	file = filepath.ToSlash(strings.TrimPrefix(filepath.Clean(anchor[:firstColon]), "./"))
	section = anchor[firstColon+1 : lastColon]
	lineSpec := anchor[lastColon+1:]
	if dash := strings.IndexByte(lineSpec, '-'); dash > 0 {
		s, err1 := strconv.Atoi(lineSpec[:dash])
		e, err2 := strconv.Atoi(lineSpec[dash+1:])
		if err1 != nil || err2 != nil || s <= 0 || e < s {
			return "", "", 0, 0, false
		}
		return file, section, s, e, true
	}
	s, err := strconv.Atoi(lineSpec)
	if err != nil || s <= 0 {
		return "", "", 0, 0, false
	}
	return file, section, s, s, true
}

func trackBFileFromAnchor(anchor string) string {
	f, _, _, _, ok := ParseTrackBAnchor(anchor)
	if !ok {
		return ""
	}
	return f
}

// TrackBObligations returns a deterministic list independent of injection and cooldown.
func (st *SessionStateV2) TrackBObligations(openOnly bool) []TrackBObligationRow {
	rows := make([]TrackBObligationRow, 0, len(st.RuleInstances))
	for _, inst := range st.RuleInstances {
		id, anchor, ok := trackBScope(inst.ScopeKey)
		if !ok || inst.EntityType != "L1_card" || (openOnly && inst.ObligationStatus != "open_required") {
			continue
		}
		severity, summary := inst.TrackBSeverity, inst.TrackBSummary
		if severity == "" {
			severity = "unknown"
		}
		if summary == "" {
			summary = inst.EntityID
		}
		rows = append(rows, TrackBObligationRow{
			ObligationID:     id,
			CardID:           inst.EntityID,
			PredicateID:      inst.TrackBPredicateID,
			PredicateVersion: inst.TrackBPredicateVersion,
			Anchor:           anchor,
			Severity:         severity,
			Status:           inst.ObligationStatus,
			Summary:          summary,
			Verdict:          inst.TrackBVerdict,
			OwnerOrTicket:    inst.TrackBOwner,
			Evidence:         inst.TrackBEvidence,
			ResolutionNote:   inst.TrackBResolutionNote,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ObligationID < rows[j].ObligationID })
	return rows
}

func countOpenTrackB(st *SessionStateV2) int {
	n := 0
	for _, inst := range st.RuleInstances {
		if inst.ObligationStatus == "open_required" && inst.EntityType == "L1_card" {
			if _, _, ok := trackBScope(inst.ScopeKey); ok {
				n++
			}
		}
	}
	return n
}

// ResolveTrackBObligations validates engineer/LLM-submitted SAFE/VIOLATED/DEFERRED resolutions
// against real workspace files & line quotes via crosslang.ValidateAnchorResolutions and persists
// verified closures atomically into SessionStateV2 under bounded flock.
//
// Hard invariants:
//   - Block-severity obligations (`severity == "block"`) CANNOT be closed via resolution waiver; must fix source.
//   - Any forged line, mismatched quote, path/symlink escape, empty rationale, missing refactor plan,
//     missing owner_or_ticket, duplicate/unknown obligation_id is 100% rejected with zero state mutation.
//   - SAFE / VIOLATED (validated) transition obligation_status -> "resolved".
//   - DEFERRED (validated with owner_or_ticket + defer_reason) stays visibly open ("open_required") with
//     track_b_verdict="DEFERRED" + owner/evidence metadata, distinct from resolved items.
func ResolveTrackBObligations(
	ctx context.Context,
	store *SessionStore,
	host, session, repoRoot string,
	resolutions []crosslang.AnchorObligationResolution,
) (TrackBResolveResult, error) {
	repoHash := RepoRootHash(repoRoot)
	var out TrackBResolveResult
	_, err := sessionStoreOps{store: store}.updateSession(ctx, sessionUpdateInput{
		host:            host,
		sessionID:       session,
		contextID:       session,
		repoRootHash:    repoHash,
		requireExisting: true,
		fn: func(st *SessionStateV2) (bool, error) {
			return resolveTrackBInSession(st, store.version, repoRoot, resolutions, &out)
		},
	})
	if errors.Is(err, ErrSessionNotFound) {
		out.Errors = []string{"session not found"}
		return out, nil
	}
	if err != nil {
		return out, err
	}
	return out, nil
}

func resolveTrackBInSession(
	st *SessionStateV2,
	storeVersion, repoRoot string,
	resolutions []crosslang.AnchorObligationResolution,
	out *TrackBResolveResult,
) (bool, error) {
	out.Found = true
	if !validateResolvePreconditions(storeVersion, resolutions, st, out) {
		return false, nil
	}
	openIndexByID, openObByID := indexOpenTrackBObligations(st.RuleInstances)
	targetObs, blockErrors := collectTargetTrackBObligations(resolutions, openObByID)
	val := crosslang.ValidateAnchorResolutions(repoRoot, targetObs, resolutions)
	out.Closure = val

	allErrs := make([]string, 0, len(blockErrors)+len(val.Errors))
	allErrs = append(allErrs, blockErrors...)
	allErrs = append(allErrs, val.Errors...)
	if len(allErrs) > 0 {
		out.Passed = false
		out.Errors = allErrs
		out.Obligations = st.TrackBObligations(false)
		fillRemainingCounts(out, st)
		return false, nil
	}

	applyValidatedTrackBResolutions(st, resolutions, openIndexByID, out)
	out.Passed = true
	out.Obligations = st.TrackBObligations(false)
	fillRemainingCounts(out, st)
	return true, nil
}

func validateResolvePreconditions(
	storeVersion string,
	resolutions []crosslang.AnchorObligationResolution,
	st *SessionStateV2,
	out *TrackBResolveResult,
) bool {
	if len(resolutions) == 0 {
		out.Errors = []string{"at least one resolution entry is required"}
	} else if storeVersion == SessionV3 {
		out.Errors = []string{"P3-V3 requires attributed resolution evidence; legacy anchor resolutions are unavailable"}
	}
	if len(out.Errors) > 0 {
		out.Obligations = st.TrackBObligations(false)
		fillRemainingCounts(out, st)
		return false
	}
	return true
}

func indexOpenTrackBObligations(instances []RuleInstanceV2) (map[string]int, map[string]crosslang.TrackBAnchorObligation) {
	openIndexByID := make(map[string]int, len(instances))
	openObByID := make(map[string]crosslang.TrackBAnchorObligation, len(instances))
	for i, inst := range instances {
		id, anchor, ok := trackBScope(inst.ScopeKey)
		if !ok || inst.EntityType != "L1_card" || inst.ObligationStatus != "open_required" {
			continue
		}
		file, section, lineStart, lineEnd, parsed := ParseTrackBAnchor(anchor)
		if !parsed {
			continue
		}
		openIndexByID[id] = i
		openObByID[id] = crosslang.TrackBAnchorObligation{
			ObligationID:     id,
			CardID:           inst.EntityID,
			PredicateID:      inst.TrackBPredicateID,
			PredicateVersion: inst.TrackBPredicateVersion,
			CardTitle:        inst.TrackBSummary,
			CardStack:        "lang_agnostic",
			Severity:         inst.TrackBSeverity,
			Anchor:           anchor,
			File:             file,
			SectionOrSymbol:  section,
			LineStart:        lineStart,
			LineEnd:          lineEnd,
		}
	}
	return openIndexByID, openObByID
}

func collectTargetTrackBObligations(
	resolutions []crosslang.AnchorObligationResolution,
	openObByID map[string]crosslang.TrackBAnchorObligation,
) ([]crosslang.TrackBAnchorObligation, []string) {
	targetObs := make([]crosslang.TrackBAnchorObligation, 0, len(resolutions))
	seenTarget := make(map[string]bool, len(resolutions))
	var blockErrors []string
	for _, r := range resolutions {
		ob, ok := openObByID[r.ObligationID]
		if !ok {
			continue
		}
		if strings.EqualFold(ob.Severity, "block") {
			blockErrors = append(blockErrors, "obligation "+ob.ObligationID+" ("+ob.CardID+" @ "+ob.Anchor+") has severity=block and cannot be closed via resolution; fix the root cause in source code")
		}
		if !seenTarget[ob.ObligationID] {
			seenTarget[ob.ObligationID] = true
			targetObs = append(targetObs, ob)
		}
	}
	return targetObs, blockErrors
}

func applyValidatedTrackBResolutions(
	st *SessionStateV2,
	resolutions []crosslang.AnchorObligationResolution,
	openIndexByID map[string]int,
	out *TrackBResolveResult,
) {
	now := time.Now().UTC().Format(time.RFC3339)
	for _, r := range resolutions {
		idx, ok := openIndexByID[r.ObligationID]
		if !ok {
			continue
		}
		inst := &st.RuleInstances[idx]
		inst.TrackBEvidence = filepath.ToSlash(strings.TrimPrefix(filepath.Clean(r.EvidenceFile), "./")) + ":" + strconv.Itoa(r.EvidenceLine)
		inst.LastTransitionAt = now
		applySingleTrackBVerdict(inst, r, out)
	}
}

func applySingleTrackBVerdict(inst *RuleInstanceV2, r crosslang.AnchorObligationResolution, out *TrackBResolveResult) {
	switch r.Verdict {
	case crosslang.VerdictSafe:
		reason := "anchor_verified_safe"
		inst.ObligationStatus = "resolved"
		inst.DisplayState = "RESOLVED"
		inst.AutoResolvedReason = &reason
		inst.TrackBVerdict = string(crosslang.VerdictSafe)
		inst.TrackBOwner = ""
		inst.TrackBResolutionNote = truncateNote(r.Rationale, 240)
		out.SafeCount++
		out.Applied++
	case crosslang.VerdictViolated:
		reason := "anchor_verified_violated"
		inst.ObligationStatus = "resolved"
		inst.DisplayState = "RESOLVED"
		inst.AutoResolvedReason = &reason
		inst.TrackBVerdict = string(crosslang.VerdictViolated)
		inst.TrackBOwner = ""
		inst.TrackBResolutionNote = truncateNote(r.MinimalRefactorPlan, 240)
		out.ViolatedCount++
		out.Applied++
	case crosslang.VerdictDeferred:
		// DEFERRED stays visibly open in the ledger with grounded evidence + owner + reason (never miscounted as fixed).
		inst.ObligationStatus = "open_required"
		inst.DisplayState = "FIRED"
		inst.AutoResolvedReason = nil
		inst.TrackBVerdict = string(crosslang.VerdictDeferred)
		inst.TrackBOwner = strings.TrimSpace(r.OwnerOrTicket)
		inst.TrackBResolutionNote = truncateNote(r.DeferReason, 240)
		out.DeferredCount++
		out.Applied++
	}
}

func fillRemainingCounts(out *TrackBResolveResult, st *SessionStateV2) {
	tiers := st.SummarizeOpenTiers(nil)
	out.RemainingBlock = tiers.TotalBlock()
	out.RemainingAuditRequired = tiers.TotalAuditRequired()
	out.RemainingOpenRequired = st.SyncOpenRequiredCount()
}

func truncateNote(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

func formatTrackBNotice(opts EngineOptions, storeVersion string, env eventbus.EnvelopeV2, shown, total int) string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	stateRoot := opts.StateRoot
	if abs, err := filepath.Abs(stateRoot); err == nil {
		stateRoot = abs
	}
	versionFlag := ""
	if storeVersion == SessionV3 {
		versionFlag = " --session-version " + SessionV3
	}
	return fmt.Sprintf("[Track B] shown %d/%d. Full list: yct-developer obligations --root %s --host %s --session %s --state-dir %s --open-only --json%s",
		shown, total, quote(opts.RepoRoot), quote(env.Host), quote(env.ContextID), quote(stateRoot), versionFlag)
}
