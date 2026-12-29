package evidence

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

func TopologyRuleRevision(snap tokenize.SnapshotV2, requireVersions bool) string {
	var revisions []string
	for _, card := range snap.L1Cards {
		if slices.Contains(card.TriggerFingerprints, StateRoutingFingerprint) {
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

func TopologyGroups(facts []archgraph.ScopedFact) map[string][]archgraph.ScopedFact {
	groups := make(map[string][]archgraph.ScopedFact, len(facts))
	for _, fact := range facts {
		groups[fact.IssueKey] = append(groups[fact.IssueKey], fact)
	}
	return groups
}

func TopologyDigest(witnesses []archgraph.ScopedFact) (string, bool) {
	facts := make([]string, 0, len(witnesses))
	for _, witness := range witnesses {
		if witness.Coverage != archfacts.Complete || witness.Digest == nil {
			return "", false
		}
		facts = append(facts, witness.Digest.ID())
	}
	return (archfacts.FactDigest{Dependencies: facts}).ID(), len(facts) > 0
}

func IsStrictTopologyResolution(r *state.V3Resolution) bool {
	return r != nil && strings.HasPrefix(r.Digest, archgraph.ResolutionVersion+":")
}

type strictTopologyOwner struct {
	owner string
	row   *state.V3TopologyIssue
}

// Inspect only topology rows already stored in this session. A fresh observation
// takes ownership of active strict conclusions. Missing evidence keeps the row
// at its original anchor and invalidates its conclusion there.
func ReconcileStrictTopology(st *state.SessionStateV2, file string, after *state.V3Observation) (prior map[string]state.V3TopologyIssue, related map[string]bool) {
	if filepath.Ext(file) != ".go" {
		return nil, nil
	}
	active, related := indexActiveTopology(after)
	rows := make(map[string][]strictTopologyOwner)
	for _, evidence := range st.V3.Evidence {
		collectEvidenceTopologyOwners(evidence, file, active, related, rows)
	}
	prior = make(map[string]state.V3TopologyIssue, len(related))
	for key := range related {
		if kept, ok := reconcileStrictKeyOwners(rows[key], file, active[key], after); ok {
			prior[key] = kept
		}
	}
	return prior, related
}

func indexActiveTopology(after *state.V3Observation) (map[string]bool, map[string]bool) {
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
	evidence state.V3FileEvidence,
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
		if IsStrictTopologyResolution(row.Resolution) && isStrictRowRelated(row, evidence.File, file, active[key]) {
			related[key] = true
		}
	}
}

func isStrictRowRelated(row *state.V3TopologyIssue, ownerFile, targetFile string, activeKey bool) bool {
	if ownerFile == targetFile || activeKey {
		return true
	}
	return slices.ContainsFunc(row.Witnesses, func(f archgraph.ScopedFact) bool {
		return slices.ContainsFunc(f.Anchors, func(at archfacts.Anchor) bool { return at.File == targetFile })
	})
}

func reconcileStrictKeyOwners(owners []strictTopologyOwner, file string, isActive bool, after *state.V3Observation) (state.V3TopologyIssue, bool) {
	keep := findStrictOwnerIndex(owners, file)
	var kept state.V3TopologyIssue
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
		if IsStrictTopologyResolution(owner.row.Resolution) && (keep < 0 || owner.owner == file) {
			keep = i
		}
	}
	return keep
}

func applyStrictOwnerRetention(owner strictTopologyOwner, file string, isActive bool, after *state.V3Observation) (state.V3TopologyIssue, bool) {
	if isActive {
		return *owner.row, true
	}
	if owner.owner != file {
		owner.row.Validity = "unverified"
		if after != nil && after.State != nil {
			owner.row.Validity = "invalid"
		}
	}
	return state.V3TopologyIssue{}, false
}

func unavailableTopologyWitnesses(witnesses []archgraph.ScopedFact) []archgraph.ScopedFact {
	witnesses = slices.Clone(witnesses)
	for i := range witnesses {
		witnesses[i].Coverage = archfacts.ExternalUnavailable
		witnesses[i].Digest = nil
	}
	return witnesses
}

func ReconcileV3Topology(before *state.V3Observation, after state.V3Observation, prior []state.V3TopologyIssue,
	strictPrior map[string]state.V3TopologyIssue, strictRelated map[string]bool) []state.V3TopologyIssue {
	old := make(map[string]state.V3TopologyIssue, len(prior)+len(strictPrior))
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
		previous = TopologyGroups(before.Topology)
	}
	groups := TopologyGroups(after.Topology)
	out := make([]state.V3TopologyIssue, 0, len(groups)+len(old))
	for key, witnesses := range groups {
		issue := buildReconciledTopologyIssue(reconcileTopoIssueInput{
			key: key, witnesses: witnesses, before: before, after: after,
			prevWitnesses: previous[key], priorIssue: old[key], paired: paired,
		})
		out = append(out, issue)
		delete(previous, key)
		delete(old, key)
	}
	out = appendRemovedTopologyIssues(out, previous, old, after.Internal.TopologyRule)
	out = appendUnattributableTopologyIssues(out, old, strictRelated, after)
	slices.SortFunc(out, func(a, b state.V3TopologyIssue) int { return strings.Compare(a.IssueKey, b.IssueKey) })
	return out
}

type reconcileTopoIssueInput struct {
	key           string
	witnesses     []archgraph.ScopedFact
	before        *state.V3Observation
	after         state.V3Observation
	prevWitnesses []archgraph.ScopedFact
	priorIssue    state.V3TopologyIssue
	paired        bool
}

func buildReconciledTopologyIssue(in reconcileTopoIssueInput) state.V3TopologyIssue {
	first := in.witnesses[0]
	issue := state.V3TopologyIssue{
		IssueKey: in.key, Kind: first.Kind, Subject: first.Subject, Witnesses: in.witnesses,
		RuleRevision: in.after.Internal.TopologyRule, Change: state.ChangeUnattributable, Resolution: in.priorIssue.Resolution,
	}
	digest, complete := TopologyDigest(in.witnesses)
	beforeDigest, beforeComplete := TopologyDigest(in.prevWitnesses)
	if in.paired && complete {
		sameBlob := in.before.Fingerprints.BlobSHA256 == in.after.Fingerprints.BlobSHA256
		issue.Change = classifyTopologyChange(len(in.witnesses), len(in.prevWitnesses), digest, beforeDigest, beforeComplete, sameBlob)
	}
	reviewDigest, reviewRule := topologyReviewTarget(first, digest, issue.RuleRevision)
	applyTopologyReviewResolution(&issue, first, in.witnesses, reviewDigest, reviewRule, complete)
	if issue.Resolution != nil {
		issue.Validity = ResolutionValidity(*issue.Resolution, reviewDigest, issue.RuleRevision, complete)
	}
	return issue
}

func applyTopologyReviewResolution(
	issue *state.V3TopologyIssue,
	first archgraph.ScopedFact,
	witnesses []archgraph.ScopedFact,
	reviewDigest, reviewRule string,
	complete bool,
) {
	if !complete || reviewDigest == "" {
		return
	}
	if !first.StrictReview && IsStrictTopologyResolution(issue.Resolution) {
		return
	}
	if slices.ContainsFunc(witnesses, func(f archgraph.ScopedFact) bool { return !f.Reviewed }) {
		return
	}
	if issue.Resolution == nil || issue.Resolution.Digest != reviewDigest {
		issue.Resolution = &state.V3Resolution{Digest: reviewDigest, RuleRevision: reviewRule}
	}
	if first.StrictReview {
		issue.Witnesses = first.ReviewWitnesses
	}
}

func classifyTopologyChange(currLen, prevLen int, digest, beforeDigest string, beforeComplete, sameBlob bool) state.ChangeClass {
	if prevLen == 0 {
		return state.ChangeIntroduced
	}
	if !beforeComplete {
		return state.ChangeUnattributable
	}
	if currLen > prevLen {
		return state.ChangeWorsened
	}
	if beforeDigest == digest && sameBlob {
		return state.ChangeUnchangedLegacy
	}
	return state.ChangeTouchedUnchanged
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
	out []state.V3TopologyIssue,
	previous map[string][]archgraph.ScopedFact,
	old map[string]state.V3TopologyIssue,
	ruleRevision string,
) []state.V3TopologyIssue {
	for key, witnesses := range previous {
		if _, complete := TopologyDigest(witnesses); !complete {
			continue
		}
		issue := old[key]
		issue.IssueKey, issue.Kind, issue.Subject = key, witnesses[0].Kind, witnesses[0].Subject
		issue.Change = state.ChangeRemoved
		issue.RuleRevision = ruleRevision
		if IsStrictTopologyResolution(issue.Resolution) {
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
	out []state.V3TopologyIssue,
	old map[string]state.V3TopologyIssue,
	strictRelated map[string]bool,
	after state.V3Observation,
) []state.V3TopologyIssue {
	for _, issue := range old {
		related := strictRelated[issue.IssueKey]
		if issue.Resolution == nil && !(related && after.State == nil) {
			continue
		}
		issue.Change, issue.RuleRevision = state.ChangeUnattributable, after.Internal.TopologyRule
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

func ResolutionValidity(review state.V3Resolution, digest, revision string, complete bool) string {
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
