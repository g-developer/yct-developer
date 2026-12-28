package fsm

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

type v3TopologyIssue struct {
	IssueKey     string                 `json:"issue_key"`
	Kind         string                 `json:"kind"`
	Subject      string                 `json:"subject"`
	Witnesses    []archgraph.ScopedFact `json:"witnesses"`
	RuleRevision string                 `json:"rule_revision"`
	Change       ChangeClass            `json:"change"`
	Resolution   *v3Resolution          `json:"resolution,omitempty"`
	Validity     string                 `json:"resolution_validity,omitempty"`
}

func topologyRuleRevision(snap tokenize.SnapshotV2, requireVersions bool) string {
	var revisions []string
	for _, card := range snap.L1Cards {
		if slices.Contains(card.TriggerFingerprints, stateRoutingFingerprint) {
			if requireVersions && strings.TrimSpace(card.Version) == "" {
				return ""
			}
			revisions = append(revisions, card.CardID+"@"+card.Version)
		}
	}
	if requireVersions && len(revisions) == 0 {
		return ""
	}
	slices.Sort(revisions)
	return archgraph.PackVersion + "|" + strings.Join(revisions, "|")
}

func topologyGroups(facts []archgraph.ScopedFact) map[string][]archgraph.ScopedFact {
	groups := make(map[string][]archgraph.ScopedFact, len(facts))
	for _, fact := range facts {
		groups[fact.IssueKey] = append(groups[fact.IssueKey], fact)
	}
	return groups
}

func topologyDigest(witnesses []archgraph.ScopedFact) (string, bool) {
	facts := make([]string, 0, len(witnesses))
	for _, witness := range witnesses {
		if witness.Coverage != archfacts.Complete || witness.Digest == nil {
			return "", false
		}
		facts = append(facts, witness.Digest.ID())
	}
	return (archfacts.FactDigest{Dependencies: facts}).ID(), len(facts) > 0
}

func isStrictTopologyResolution(r *v3Resolution) bool {
	return r != nil && strings.HasPrefix(r.Digest, archgraph.ResolutionVersion+":")
}

type strictTopologyOwner struct {
	owner string
	row   *v3TopologyIssue
}

// Inspect only topology rows already stored in this session. A fresh observation
// takes ownership of active strict conclusions. Missing evidence keeps the row
// at its original anchor and invalidates its conclusion there.
func reconcileStrictTopology(st *SessionStateV2, file string, after *v3Observation) (prior map[string]v3TopologyIssue, related map[string]bool) {
	if filepath.Ext(file) != ".go" {
		return nil, nil
	}
	active, related := indexActiveTopology(after)
	rows := make(map[string][]strictTopologyOwner)
	for _, evidence := range st.v3.evidence {
		collectEvidenceTopologyOwners(evidence, file, active, related, rows)
	}
	prior = make(map[string]v3TopologyIssue, len(related))
	for key := range related {
		if kept, ok := reconcileStrictKeyOwners(rows[key], file, active[key], after); ok {
			prior[key] = kept
		}
	}
	return prior, related
}

func indexActiveTopology(after *v3Observation) (map[string]bool, map[string]bool) {
	if after == nil {
		return make(map[string]bool), make(map[string]bool)
	}
	active := make(map[string]bool, len(after.Topology))
	related := make(map[string]bool, len(after.Topology))
	for _, fact := range after.Topology {
		active[fact.IssueKey] = true
		if fact.StrictReview {
			related[fact.IssueKey] = true
		}
	}
	return active, related
}

func collectEvidenceTopologyOwners(
	evidence v3FileEvidence,
	file string,
	active, related map[string]bool,
	rows map[string][]strictTopologyOwner,
) {
	for i := range evidence.Topology {
		row := &evidence.Topology[i]
		if row.Resolution == nil {
			continue
		}
		key := row.IssueKey
		rows[key] = append(rows[key], strictTopologyOwner{evidence.File, row})
		if isStrictTopologyResolution(row.Resolution) && isStrictRowRelated(row, evidence.File, file, active[key]) {
			related[key] = true
		}
	}
}

func isStrictRowRelated(row *v3TopologyIssue, ownerFile, targetFile string, activeKey bool) bool {
	if ownerFile == targetFile || activeKey {
		return true
	}
	return slices.ContainsFunc(row.Witnesses, func(f archgraph.ScopedFact) bool {
		return slices.ContainsFunc(f.Anchors, func(at archfacts.Anchor) bool { return at.File == targetFile })
	})
}

func reconcileStrictKeyOwners(owners []strictTopologyOwner, file string, isActive bool, after *v3Observation) (v3TopologyIssue, bool) {
	keep := findStrictOwnerIndex(owners, file)
	var kept v3TopologyIssue
	hasKept := false
	if keep >= 0 {
		kept, hasKept = applyStrictOwnerRetention(owners[keep], file, isActive, after)
	}
	for i, owner := range owners {
		if i != keep || isActive && owner.owner != file {
			owner.row.Resolution, owner.row.Validity = nil, ""
		}
	}
	return kept, hasKept
}

func findStrictOwnerIndex(owners []strictTopologyOwner, file string) int {
	keep := -1
	for i, owner := range owners {
		if isStrictTopologyResolution(owner.row.Resolution) && (keep < 0 || owner.owner == file) {
			keep = i
		}
	}
	return keep
}

func applyStrictOwnerRetention(owner strictTopologyOwner, file string, isActive bool, after *v3Observation) (v3TopologyIssue, bool) {
	if isActive {
		return *owner.row, true
	}
	if owner.owner != file {
		owner.row.Validity = "unverified"
		if after != nil && after.State != nil {
			owner.row.Validity = "invalid"
		}
	}
	return v3TopologyIssue{}, false
}

func unavailableTopologyWitnesses(witnesses []archgraph.ScopedFact) []archgraph.ScopedFact {
	witnesses = slices.Clone(witnesses)
	for i := range witnesses {
		witnesses[i].Coverage = archfacts.ExternalUnavailable
		witnesses[i].Digest = nil
	}
	return witnesses
}

func reconcileV3Topology(before *v3Observation, after v3Observation, prior []v3TopologyIssue,
	strictPrior map[string]v3TopologyIssue, strictRelated map[string]bool) []v3TopologyIssue {
	old := make(map[string]v3TopologyIssue, len(prior)+len(strictPrior))
	for _, issue := range prior {
		old[issue.IssueKey] = issue
	}
	for key, issue := range strictPrior {
		old[key] = issue
	}
	var previous map[string][]archgraph.ScopedFact
	paired := before != nil && before.State != nil && after.State != nil &&
		before.State.OtherInputs == after.State.OtherInputs
	if paired {
		previous = topologyGroups(before.Topology)
	}
	groups := topologyGroups(after.Topology)
	out := make([]v3TopologyIssue, 0, len(groups)+len(old))
	for key, witnesses := range groups {
		issue := buildReconciledTopologyIssue(reconcileTopoIssueInput{
			key: key, witnesses: witnesses, before: before, after: after,
			prevWitnesses: previous[key], priorIssue: old[key], paired: paired,
		})
		out = append(out, issue)
		delete(previous, key)
		delete(old, key)
	}
	out = appendRemovedTopologyIssues(out, previous, old, after.internal.topologyRule)
	out = appendUnattributableTopologyIssues(out, old, strictRelated, after)
	slices.SortFunc(out, func(a, b v3TopologyIssue) int { return strings.Compare(a.IssueKey, b.IssueKey) })
	return out
}

type reconcileTopoIssueInput struct {
	key           string
	witnesses     []archgraph.ScopedFact
	before        *v3Observation
	after         v3Observation
	prevWitnesses []archgraph.ScopedFact
	priorIssue    v3TopologyIssue
	paired        bool
}

func buildReconciledTopologyIssue(in reconcileTopoIssueInput) v3TopologyIssue {
	first := in.witnesses[0]
	issue := v3TopologyIssue{
		IssueKey: in.key, Kind: first.Kind, Subject: first.Subject, Witnesses: in.witnesses,
		RuleRevision: in.after.internal.topologyRule, Change: unattributable, Resolution: in.priorIssue.Resolution,
	}
	digest, complete := topologyDigest(in.witnesses)
	beforeDigest, beforeComplete := topologyDigest(in.prevWitnesses)
	if in.paired && complete {
		sameBlob := in.before.Fingerprints.BlobSHA256 == in.after.Fingerprints.BlobSHA256
		issue.Change = classifyTopologyChange(len(in.witnesses), len(in.prevWitnesses), digest, beforeDigest, beforeComplete, sameBlob)
	}
	reviewDigest, reviewRule := topologyReviewTarget(first, digest, issue.RuleRevision)
	applyTopologyReviewResolution(&issue, first, in.witnesses, reviewDigest, reviewRule, complete)
	if issue.Resolution != nil {
		issue.Validity = resolutionValidity(*issue.Resolution, reviewDigest, issue.RuleRevision, complete)
	}
	return issue
}

func applyTopologyReviewResolution(
	issue *v3TopologyIssue,
	first archgraph.ScopedFact,
	witnesses []archgraph.ScopedFact,
	reviewDigest, reviewRule string,
	complete bool,
) {
	if !complete || reviewDigest == "" {
		return
	}
	if !first.StrictReview && isStrictTopologyResolution(issue.Resolution) {
		return
	}
	if slices.ContainsFunc(witnesses, func(f archgraph.ScopedFact) bool { return !f.Reviewed }) {
		return
	}
	if issue.Resolution == nil || issue.Resolution.Digest != reviewDigest {
		issue.Resolution = &v3Resolution{Digest: reviewDigest, RuleRevision: reviewRule}
	}
	if first.StrictReview {
		issue.Witnesses = first.ReviewWitnesses
	}
}

func classifyTopologyChange(currLen, prevLen int, digest, beforeDigest string, beforeComplete, sameBlob bool) ChangeClass {
	if prevLen == 0 {
		return introduced
	}
	if !beforeComplete {
		return unattributable
	}
	if currLen > prevLen {
		return worsened
	}
	if beforeDigest == digest && sameBlob {
		return unchangedLegacy
	}
	return touchedUnchanged
}

func topologyReviewTarget(first archgraph.ScopedFact, digest, ruleRevision string) (string, string) {
	if !first.StrictReview {
		return digest, ruleRevision
	}
	if first.ReviewRule != ruleRevision {
		return "", first.ReviewRule
	}
	return first.ReviewDigest, first.ReviewRule
}

func appendRemovedTopologyIssues(
	out []v3TopologyIssue,
	previous map[string][]archgraph.ScopedFact,
	old map[string]v3TopologyIssue,
	ruleRevision string,
) []v3TopologyIssue {
	for key, witnesses := range previous {
		if _, complete := topologyDigest(witnesses); !complete {
			continue
		}
		issue := old[key]
		issue.IssueKey, issue.Kind, issue.Subject = key, witnesses[0].Kind, witnesses[0].Subject
		issue.Change = removed
		issue.RuleRevision = ruleRevision
		if isStrictTopologyResolution(issue.Resolution) {
			issue.Witnesses = unavailableTopologyWitnesses(issue.Witnesses)
		} else {
			issue.Witnesses = []archgraph.ScopedFact{}
		}
		if issue.Resolution != nil {
			issue.Validity = "invalid"
		}
		out = append(out, issue)
		delete(old, key)
	}
	return out
}

func appendUnattributableTopologyIssues(
	out []v3TopologyIssue,
	old map[string]v3TopologyIssue,
	strictRelated map[string]bool,
	after v3Observation,
) []v3TopologyIssue {
	for _, issue := range old {
		related := strictRelated[issue.IssueKey]
		if issue.Resolution == nil && !(related && after.State == nil) {
			continue
		}
		issue.Change, issue.RuleRevision = unattributable, after.internal.topologyRule
		if related {
			issue.Witnesses = unavailableTopologyWitnesses(issue.Witnesses)
		} else {
			issue.Witnesses = []archgraph.ScopedFact{}
		}
		issue.Validity = "unverified"
		if after.State != nil {
			issue.Validity = "invalid"
		}
		out = append(out, issue)
	}
	return out
}

func resolutionValidity(review v3Resolution, digest, revision string, complete bool) string {
	if !complete {
		return "unverified"
	}
	if review.Digest != digest {
		return "invalid"
	}
	if review.RuleRevision != revision {
		return "audit_pending"
	}
	return "valid"
}
