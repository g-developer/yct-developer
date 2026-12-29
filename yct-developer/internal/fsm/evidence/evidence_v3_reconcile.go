package evidence

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/fingerprints"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
)

func indexV3Issues(issues []state.V3Issue) map[string]state.V3Issue {
	out := make(map[string]state.V3Issue, len(issues))
	for _, issue := range issues {
		out[issue.IssueKey] = issue
	}
	return out
}

func RecordV3Evidence(st *state.SessionStateV2, file string, before *state.V3Observation, after state.V3Observation, raw []crosslang.HighLevelSignal) []crosslang.TrackBAnchorObligation {
	pos := slices.IndexFunc(st.V3.Evidence, func(e state.V3FileEvidence) bool { return e.File == file })
	var previous map[string]state.V3Issue
	var previousTopology []state.V3TopologyIssue
	if pos >= 0 {
		previousTopology = st.V3.Evidence[pos].Topology
		previous = indexV3Issues(st.V3.Evidence[pos].Issues)
	} else {
		previous = make(map[string]state.V3Issue)
	}
	syncV3CoverageAfter(st, file, after)

	var baseline map[string]state.V3Issue
	if before != nil {
		baseline = indexV3Issues(before.Issues)
	} else {
		baseline = make(map[string]state.V3Issue)
	}

	debt := reconcilePresentV3Issues(st, before, &after, baseline, previous)
	reconcileRemovedV3Issues(st, before, &after, baseline, previous)
	reconcileMissingV3Issues(st, &after, previous)

	slices.SortFunc(after.Issues, func(a, b state.V3Issue) int { return strings.Compare(a.IssueKey, b.IssueKey) })
	strictPrior, strictRelated := ReconcileStrictTopology(st, file, &after)
	entry := state.V3FileEvidence{
		File: file, Signals: state.EmptySlice(raw), Issues: state.EmptySlice(after.Issues),
		Topology: ReconcileV3Topology(before, after, previousTopology, strictPrior, strictRelated), Sites: after.Fingerprints.Sites,
	}
	if pos < 0 {
		st.V3.Evidence = append(st.V3.Evidence, entry)
	} else {
		st.V3.Evidence[pos] = entry
	}
	return debt
}

func syncV3CoverageAfter(st *state.SessionStateV2, file string, after state.V3Observation) {
	for i, c := range st.V3.Coverage {
		if c.Subject == file && LegacyLocalCapability(c.Predicate) {
			st.V3.Coverage[i].State = CoverageFor(after, c.Predicate)
		}
	}
	for _, c := range after.Coverage {
		putV3Coverage(st, c)
	}
}

func reconcilePresentV3Issues(
	st *state.SessionStateV2,
	before *state.V3Observation,
	after *state.V3Observation,
	baseline map[string]state.V3Issue,
	previous map[string]state.V3Issue,
) []crosslang.TrackBAnchorObligation {
	var debt []crosslang.TrackBAnchorObligation
	for i := range after.Issues {
		now := &after.Issues[i]
		old, wasPresent := baseline[now.IssueKey]
		paired := Comparable(*after, before, now.Fact.Capability) &&
			(!wasPresent || Comparable(*after, before, old.Fact.Capability))
		now.Change = state.ChangeUnattributable
		if paired {
			now.Change = classifyV3IssueChange(before, *after, *now, old, wasPresent)
		}
		delete(baseline, now.IssueKey)
		prior := previous[now.IssueKey]
		delete(previous, now.IssueKey)
		now.Resolution = prior.Resolution
		refreshValidity(now, CoverageFor(*after, now.Fact.Capability) == archfacts.Complete)
		if paired {
			moveV3Issue(st, *now)
		}
		if (now.Change == state.ChangeIntroduced || now.Change == state.ChangeWorsened) && V3MandatoryStop(*now) {
			debt = append(debt, now.Finding)
		}
	}
	return debt
}

func classifyV3IssueChange(before *state.V3Observation, after state.V3Observation, now, old state.V3Issue, wasPresent bool) state.ChangeClass {
	if !wasPresent {
		sameSignal := slices.Contains(before.SignalKeys, now.Finding.SignalID+"|"+now.Fact.Subject)
		sameSemantics := now.Fact.Capability != "go-lock-order" && before.Semantics != "" && before.Semantics == after.Semantics
		if sameSignal || sameSemantics {
			return state.ChangeTouchedUnchanged
		}
		return state.ChangeIntroduced
	}
	if SeverityRank(now.Fact.Severity) > SeverityRank(old.Fact.Severity) {
		return state.ChangeWorsened
	}
	if now.Fact.ID() != old.Fact.ID() || before.Fingerprints.BlobSHA256 != after.Fingerprints.BlobSHA256 {
		return state.ChangeTouchedUnchanged
	}
	return state.ChangeUnchangedLegacy
}

func reconcileRemovedV3Issues(
	st *state.SessionStateV2,
	before *state.V3Observation,
	after *state.V3Observation,
	baseline map[string]state.V3Issue,
	previous map[string]state.V3Issue,
) {
	for key, issue := range baseline {
		if !isV3IssueRemoved(before, *after, issue) {
			continue
		}
		delete(previous, key)
		issue.Change, issue.Present = state.ChangeRemoved, false
		issue.Fact = ObservedFact(*after, issue, nil)
		issue.RuleRevision = after.Internal.Revisions[issue.Finding.CardID]
		issue.Resolution = &state.V3Resolution{Digest: issue.Fact.ID(), RuleRevision: issue.RuleRevision}
		issue.Validity = "valid"
		closeV3Issue(st, issue)
		after.Issues = append(after.Issues, issue)
	}
}

func isV3IssueRemoved(before *state.V3Observation, after state.V3Observation, issue state.V3Issue) bool {
	if !Comparable(after, before, issue.Fact.Capability) || AbsenceCoverage(after, issue) != archfacts.Complete {
		return false
	}
	if issue.Finding.SignalID == crosslang.SigConcLockOrderInversion && !Comparable(after, before, "go-lock-order") {
		return false
	}
	if issue.Fact.Capability == "local-syntax" && before.Semantics == after.Semantics {
		return false
	}
	return !slices.Contains(after.SignalKeys, issue.Finding.SignalID+"|"+issue.Fact.Subject)
}

func reconcileMissingV3Issues(st *state.SessionStateV2, after *state.V3Observation, previous map[string]state.V3Issue) {
	for _, issue := range previous {
		issue.Change, issue.Present = state.ChangeUnattributable, false
		issue.Fact = ObservedFact(*after, issue, nil)
		issue.RuleRevision = after.Internal.Revisions[issue.Finding.CardID]
		covState := AbsenceCoverage(*after, issue)
		putV3Coverage(st, archfacts.Coverage{
			Predicate: issue.Finding.SignalID, Subject: issue.Fact.Subject, State: covState,
		})
		refreshValidity(&issue, covState == archfacts.Complete)
		after.Issues = append(after.Issues, issue)
	}
}

type v3StopRule struct {
	requireScoped bool
	signalID      string
}

var v3ScopedStopRules = map[string]v3StopRule{
	"go-lock-order":                       {requireScoped: false, signalID: crosslang.SigConcLockOrderInversion},
	"java-jdbc-lock-syntax":               {requireScoped: true, signalID: crosslang.SigConcIOUnderLock},
	"nginx-location-directives":           {requireScoped: true, signalID: crosslang.SigNetRetryStormOrNoBackoff},
	"k8s-prestop-grace":                   {requireScoped: true, signalID: crosslang.SigNetLBHealthcheckOrDrainRisk},
	crosslang.ComposeStopSignalCapability: {requireScoped: true, signalID: crosslang.SigNetLBHealthcheckOrDrainRisk},
}

// Only producer capabilities with frozen blocking controls inherit Stop here.
func V3MandatoryStop(issue state.V3Issue) bool {
	if issue.Finding.Severity != "block" {
		return false
	}
	producer, _, scoped := strings.Cut(issue.Fact.Capability, ":")
	if producer == "local-syntax" {
		return (issue.LocalGoStopSignal == "go-lock-order" && issue.Finding.SignalID == crosslang.SigConcLockOrderInversion) ||
			(issue.LocalGoStopSignal == "go-sync-mutex-sleep" && issue.Finding.SignalID == crosslang.SigConcIOUnderLock)
	}
	rule, ok := v3ScopedStopRules[producer]
	return ok && scoped == rule.requireScoped && issue.Finding.SignalID == rule.signalID
}

func putV3Coverage(st *state.SessionStateV2, c archfacts.Coverage) {
	i := slices.IndexFunc(st.V3.Coverage, func(old archfacts.Coverage) bool {
		return old.Subject == c.Subject && old.Predicate == c.Predicate
	})
	if i < 0 {
		st.V3.Coverage = append(st.V3.Coverage, c)
	} else {
		st.V3.Coverage[i] = c
	}
}

func MarkV3Unavailable(st *state.SessionStateV2, file string) {
	if !state.ValidV3File(file) {
		return
	}
	_, strictRelated := ReconcileStrictTopology(st, file, nil)
	for _, predicate := range []string{"local-syntax", "go-lock-order", "go-types"} {
		putV3Coverage(st, archfacts.Coverage{Predicate: predicate, Subject: file, State: archfacts.ExternalUnavailable})
	}
	for i, c := range st.V3.Coverage {
		if c.Subject == file && LegacyLocalCapability(c.Predicate) {
			st.V3.Coverage[i].State = archfacts.ExternalUnavailable
		}
	}
	for i := range st.V3.Evidence {
		if st.V3.Evidence[i].File == file {
			MarkFileEvidenceUnavailable(st, &st.V3.Evidence[i], strictRelated)
		}
	}
}

func MarkFileEvidenceUnavailable(st *state.SessionStateV2, evidence *state.V3FileEvidence, strictRelated map[string]bool) {
	for j := range evidence.Issues {
		issue := &evidence.Issues[j]
		issue.Change, issue.Present = state.ChangeUnattributable, false
		refreshValidity(issue, false)
		putV3Coverage(st, archfacts.Coverage{Predicate: issue.Finding.SignalID, Subject: issue.Fact.Subject, State: archfacts.ExternalUnavailable})
	}
	for j := range evidence.Topology {
		issue := &evidence.Topology[j]
		putV3Coverage(st, archfacts.Coverage{Predicate: issue.Kind, Subject: issue.Subject, State: archfacts.ExternalUnavailable})
		issue.Change = state.ChangeUnattributable
		if strictRelated[issue.IssueKey] {
			issue.Witnesses = unavailableTopologyWitnesses(issue.Witnesses)
		} else {
			issue.Witnesses = []archgraph.ScopedFact{}
		}
		if issue.Resolution != nil {
			issue.Validity = "unverified"
		}
	}
}

func refreshValidity(i *state.V3Issue, complete bool) {
	if i.Resolution == nil {
		return
	}
	switch {
	case !complete:
		i.Validity = "unverified"
	case i.Present || i.Resolution.Digest != i.Fact.ID():
		i.Validity = "invalid"
	case i.Resolution.RuleRevision != i.RuleRevision:
		i.Validity = "audit_pending"
	default:
		i.Validity = "valid"
	}
}

var v3SeverityRanks = map[string]int{
	"block":          3,
	"audit_required": 2,
	"advisory":       1,
}

func SeverityRank(s string) int {
	return v3SeverityRanks[s]
}

func moveV3Issue(st *state.SessionStateV2, issue state.V3Issue) {
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		id, _, ok := state.TrackBScope(inst.ScopeKey)
		if ok && id == issue.IssueKey {
			inst.ScopeKey = "track_b:" + issue.IssueKey + "@" + issue.Finding.Anchor
		}
	}
}

func closeV3Issue(st *state.SessionStateV2, issue state.V3Issue) {
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		id, _, ok := state.TrackBScope(inst.ScopeKey)
		if ok && id == issue.IssueKey && inst.ObligationStatus == "open_required" {
			reason := "attributed_fact_removed"
			UpsertRuleInstance(st, RuleInstanceUpsert{
				EntityType:       inst.EntityType,
				EntityID:         inst.EntityID,
				ScopeKey:         inst.ScopeKey,
				ObligationStatus: "resolved",
				DisplayState:     "RESOLVED",
				ResolvedReason:   &reason,
			})
		}
	}
}

// AttributedSites compares against the paired before image even if an unpaired event observed
// the after image first, requiring positive restoration evidence for wire fields.
func AttributedSites(before, after state.BlobFingerprintResult, st *state.SessionStateV2) state.SiteDeltaResult {
	_, delta := fingerprints.ReconcileFileObservation(nil, after, &before, st.TurnIndex)
	for _, old := range before.Sites {
		if slices.ContainsFunc(after.Sites, func(site state.SiteObservationV2) bool {
			return site.Fingerprint == old.Fingerprint && site.ConstructIdentity == old.ConstructIdentity
		}) {
			continue
		}
		if old.Fingerprint == fingerprints.WireFingerprintProducerID &&
			(!fingerprints.WireFieldRestored(after.WireShape, old) || !fingerprints.WireRiskBeforeEdit(&before, after.WireShape, old)) {
			continue
		}
		fingerprints.ResolveObservedSites(st, []state.SiteObservationV2{old}, "attributed_fact_removed")
	}
	return delta
}
