package fsm

import (
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func indexV3Issues(issues []v3Issue) map[string]v3Issue {
	out := make(map[string]v3Issue, len(issues))
	for _, issue := range issues {
		out[issue.IssueKey] = issue
	}
	return out
}

func recordV3Evidence(st *SessionStateV2, file string, before *v3Observation, after v3Observation, raw []crosslang.HighLevelSignal) []crosslang.TrackBAnchorObligation {
	pos := slices.IndexFunc(st.v3.evidence, func(e v3FileEvidence) bool { return e.File == file })
	var previous map[string]v3Issue
	var previousTopology []v3TopologyIssue
	if pos >= 0 {
		previousTopology = st.v3.evidence[pos].Topology
		previous = indexV3Issues(st.v3.evidence[pos].Issues)
	} else {
		previous = make(map[string]v3Issue)
	}
	syncV3CoverageAfter(st, file, after)

	var baseline map[string]v3Issue
	if before != nil {
		baseline = indexV3Issues(before.Issues)
	} else {
		baseline = make(map[string]v3Issue)
	}

	debt := reconcilePresentV3Issues(st, before, &after, baseline, previous)
	reconcileRemovedV3Issues(st, before, &after, baseline, previous)
	reconcileMissingV3Issues(st, &after, previous)

	slices.SortFunc(after.Issues, func(a, b v3Issue) int { return strings.Compare(a.IssueKey, b.IssueKey) })
	strictPrior, strictRelated := reconcileStrictTopology(st, file, &after)
	entry := v3FileEvidence{
		File: file, Signals: emptySlice(raw), Issues: emptySlice(after.Issues),
		Topology: reconcileV3Topology(before, after, previousTopology, strictPrior, strictRelated), Sites: after.Fingerprints.Sites,
	}
	if pos < 0 {
		st.v3.evidence = append(st.v3.evidence, entry)
	} else {
		st.v3.evidence[pos] = entry
	}
	return debt
}

func syncV3CoverageAfter(st *SessionStateV2, file string, after v3Observation) {
	for i, c := range st.v3.coverage {
		if c.Subject == file && legacyLocalCapability(c.Predicate) {
			st.v3.coverage[i].State = after.coverageFor(c.Predicate)
		}
	}
	for _, c := range after.Coverage {
		putV3Coverage(st, c)
	}
}

func reconcilePresentV3Issues(
	st *SessionStateV2,
	before *v3Observation,
	after *v3Observation,
	baseline map[string]v3Issue,
	previous map[string]v3Issue,
) []crosslang.TrackBAnchorObligation {
	var debt []crosslang.TrackBAnchorObligation
	for i := range after.Issues {
		now := &after.Issues[i]
		old, wasPresent := baseline[now.IssueKey]
		paired := after.comparable(before, now.Fact.Capability) &&
			(!wasPresent || after.comparable(before, old.Fact.Capability))
		now.Change = unattributable
		if paired {
			now.Change = classifyV3IssueChange(before, *after, *now, old, wasPresent)
		}
		delete(baseline, now.IssueKey)
		prior := previous[now.IssueKey]
		delete(previous, now.IssueKey)
		now.Resolution = prior.Resolution
		now.refreshValidity(after.coverageFor(now.Fact.Capability) == archfacts.Complete)
		if paired {
			moveV3Issue(st, *now)
		}
		if (now.Change == introduced || now.Change == worsened) && v3MandatoryStop(*now) {
			debt = append(debt, now.Finding)
		}
	}
	return debt
}

func classifyV3IssueChange(before *v3Observation, after v3Observation, now, old v3Issue, wasPresent bool) ChangeClass {
	if !wasPresent {
		sameSignal := slices.Contains(before.SignalKeys, now.Finding.SignalID+"|"+now.Fact.Subject)
		sameSemantics := now.Fact.Capability != "go-lock-order" && before.Semantics != "" && before.Semantics == after.Semantics
		if sameSignal || sameSemantics {
			return touchedUnchanged
		}
		return introduced
	}
	if severityRank(now.Fact.Severity) > severityRank(old.Fact.Severity) {
		return worsened
	}
	if now.Fact.ID() != old.Fact.ID() || before.Fingerprints.BlobSHA256 != after.Fingerprints.BlobSHA256 {
		return touchedUnchanged
	}
	return unchangedLegacy
}

func reconcileRemovedV3Issues(
	st *SessionStateV2,
	before *v3Observation,
	after *v3Observation,
	baseline map[string]v3Issue,
	previous map[string]v3Issue,
) {
	for key, issue := range baseline {
		if !isV3IssueRemoved(before, *after, issue) {
			continue
		}
		delete(previous, key)
		issue.Change, issue.Present = removed, false
		issue.Fact = after.observedFact(issue, nil)
		issue.RuleRevision = after.internal.revisions[issue.Finding.CardID]
		issue.Resolution = &v3Resolution{Digest: issue.Fact.ID(), RuleRevision: issue.RuleRevision}
		issue.Validity = "valid"
		closeV3Issue(st, issue)
		after.Issues = append(after.Issues, issue)
	}
}

func isV3IssueRemoved(before *v3Observation, after v3Observation, issue v3Issue) bool {
	if !after.comparable(before, issue.Fact.Capability) || after.absenceCoverage(issue) != archfacts.Complete {
		return false
	}
	if issue.Finding.SignalID == crosslang.SigConcLockOrderInversion && !after.comparable(before, "go-lock-order") {
		return false
	}
	if issue.Fact.Capability == "local-syntax" && before.Semantics == after.Semantics {
		return false
	}
	return !slices.Contains(after.SignalKeys, issue.Finding.SignalID+"|"+issue.Fact.Subject)
}

func reconcileMissingV3Issues(st *SessionStateV2, after *v3Observation, previous map[string]v3Issue) {
	for _, issue := range previous {
		issue.Change, issue.Present = unattributable, false
		issue.Fact = after.observedFact(issue, nil)
		issue.RuleRevision = after.internal.revisions[issue.Finding.CardID]
		state := after.absenceCoverage(issue)
		putV3Coverage(st, archfacts.Coverage{
			Predicate: issue.Finding.SignalID, Subject: issue.Fact.Subject, State: state,
		})
		issue.refreshValidity(state == archfacts.Complete)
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
func v3MandatoryStop(issue v3Issue) bool {
	if issue.Finding.Severity != "block" {
		return false
	}
	producer, _, scoped := strings.Cut(issue.Fact.Capability, ":")
	if producer == "local-syntax" {
		return (issue.localGoStopSignal == "go-lock-order" && issue.Finding.SignalID == crosslang.SigConcLockOrderInversion) ||
			(issue.localGoStopSignal == "go-sync-mutex-sleep" && issue.Finding.SignalID == crosslang.SigConcIOUnderLock)
	}
	rule, ok := v3ScopedStopRules[producer]
	return ok && scoped == rule.requireScoped && issue.Finding.SignalID == rule.signalID
}

func putV3Coverage(st *SessionStateV2, c archfacts.Coverage) {
	i := slices.IndexFunc(st.v3.coverage, func(old archfacts.Coverage) bool {
		return old.Subject == c.Subject && old.Predicate == c.Predicate
	})
	if i < 0 {
		st.v3.coverage = append(st.v3.coverage, c)
	} else {
		st.v3.coverage[i] = c
	}
}

func markV3Unavailable(st *SessionStateV2, file string) {
	if !validV3File(file) {
		return
	}
	_, strictRelated := reconcileStrictTopology(st, file, nil)
	for _, predicate := range []string{"local-syntax", "go-lock-order", "go-types"} {
		putV3Coverage(st, archfacts.Coverage{Predicate: predicate, Subject: file, State: archfacts.ExternalUnavailable})
	}
	for i, c := range st.v3.coverage {
		if c.Subject == file && legacyLocalCapability(c.Predicate) {
			st.v3.coverage[i].State = archfacts.ExternalUnavailable
		}
	}
	for i := range st.v3.evidence {
		if st.v3.evidence[i].File == file {
			markFileEvidenceUnavailable(st, &st.v3.evidence[i], strictRelated)
		}
	}
}

func markFileEvidenceUnavailable(st *SessionStateV2, evidence *v3FileEvidence, strictRelated map[string]bool) {
	for j := range evidence.Issues {
		issue := &evidence.Issues[j]
		issue.Change, issue.Present = unattributable, false
		issue.refreshValidity(false)
		putV3Coverage(st, archfacts.Coverage{Predicate: issue.Finding.SignalID, Subject: issue.Fact.Subject, State: archfacts.ExternalUnavailable})
	}
	for j := range evidence.Topology {
		issue := &evidence.Topology[j]
		putV3Coverage(st, archfacts.Coverage{Predicate: issue.Kind, Subject: issue.Subject, State: archfacts.ExternalUnavailable})
		issue.Change = unattributable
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

func (i *v3Issue) refreshValidity(complete bool) {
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

func severityRank(s string) int {
	return v3SeverityRanks[s]
}

func moveV3Issue(st *SessionStateV2, issue v3Issue) {
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		id, _, ok := trackBScope(inst.ScopeKey)
		if ok && id == issue.IssueKey {
			inst.ScopeKey = "track_b:" + issue.IssueKey + "@" + issue.Finding.Anchor
		}
	}
}

func closeV3Issue(st *SessionStateV2, issue v3Issue) {
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		id, _, ok := trackBScope(inst.ScopeKey)
		if ok && id == issue.IssueKey && inst.ObligationStatus == "open_required" {
			reason := "attributed_fact_removed"
			upsertRuleInstance(st, ruleInstanceUpsert{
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

func emptySlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// Compare against the paired before image even if an unpaired event observed
// the after image first. An absent wire field still needs positive restoration evidence.
func attributedSites(before, after BlobFingerprintResult, st *SessionStateV2) SiteDeltaResult {
	_, delta := ReconcileFileObservation(nil, after, &before, st.TurnIndex)
	for _, old := range before.Sites {
		if slices.ContainsFunc(after.Sites, func(site SiteObservationV2) bool {
			return site.Fingerprint == old.Fingerprint && site.ConstructIdentity == old.ConstructIdentity
		}) {
			continue
		}
		if old.Fingerprint == wireFingerprintProducer.id &&
			(!wireFieldRestored(after.WireShape, old) || !wireRiskBeforeEdit(&before, after.WireShape, old)) {
			continue
		}
		resolveObservedSites(st, []SiteObservationV2{old}, "attributed_fact_removed")
	}
	return delta
}
