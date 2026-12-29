package evidence

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"slices"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

func V3NeedsRefresh(st *state.SessionStateV2, snap tokenize.SnapshotV2) bool {
	topologyRule := TopologyRuleRevision(snap, false)
	cardVersions := make(map[string]string, len(snap.L1Cards))
	for _, card := range snap.L1Cards {
		cardVersions[card.CardID] = card.Version
	}
	for _, file := range st.V3.Evidence {
		if v3FileNeedsRefresh(file, topologyRule, cardVersions) {
			return true
		}
	}
	return false
}

func v3FileNeedsRefresh(file state.V3FileEvidence, topologyRule string, cardVersions map[string]string) bool {
	for _, issue := range file.Topology {
		if issue.Resolution != nil && issue.RuleRevision != topologyRule {
			return true
		}
	}
	for _, issue := range file.Issues {
		if issue.Resolution == nil {
			continue
		}
		if ver, ok := cardVersions[issue.Finding.CardID]; !ok || ver != issue.RuleRevision {
			return true
		}
	}
	return false
}

func V3ResolvedBlocks(st *state.SessionStateV2) map[string]string {
	blocks := make(map[string]string)
	for _, inst := range st.RuleInstances {
		if inst.EntityType != "L1_card" || inst.ObligationStatus != "resolved" || inst.TrackBSeverity != "block" ||
			inst.AutoResolvedReason == nil || *inst.AutoResolvedReason != "attributed_fact_removed" {
			continue
		}
		if id, anchor, ok := state.TrackBScope(inst.ScopeKey); ok && state.IsTrackBID(id) {
			blocks[id] = anchor
		}
	}
	return blocks
}

func V3StopRechecks(st *state.SessionStateV2, blocks map[string]string, observed map[string]bool) (notes []string, incomplete bool) {
	// A fresh, complete absence can supersede an invalidated digest or rule revision.
	// Missing observations cannot supersede the old block.
	checks := make(map[string]string, len(blocks))
	for _, file := range st.V3.Evidence {
		collectFileStopRechecks(file, blocks, observed[file.File], checks)
	}
	for id, anchor := range blocks {
		status := checks[id]
		if status == "clear" {
			continue
		}
		if status == "" {
			status = "unverified"
		}
		incomplete = incomplete || status == "unverified"
		notes = append(notes, "[v3 stop recheck: "+status+"] "+id+" @ "+anchor)
	}
	slices.Sort(notes)
	return notes, incomplete
}

func collectFileStopRechecks(file state.V3FileEvidence, blocks map[string]string, isObserved bool, checks map[string]string) {
	for _, issue := range file.Issues {
		id := issue.IssueKey
		if _, ok := blocks[id]; !ok || issue.Resolution == nil || checks[id] == "block" {
			continue
		}
		checks[id] = nextStopRecheckStatus(issue, isObserved, checks[id])
	}
}

func nextStopRecheckStatus(issue state.V3Issue, isObserved bool, prev string) string {
	const (
		clear      = "clear"
		unverified = "unverified"
		block      = "block"
	)
	if !isObserved || issue.Validity == unverified {
		return unverified
	}
	if issue.Present && V3MandatoryStop(issue) {
		return block
	}
	if issue.Present && issue.Finding.Severity == block {
		return unverified
	}
	if prev == "" {
		return clear
	}
	return prev
}

