package pack

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/view"
)

const ResolutionVersion = "p3-resolution/1"

// Changes to the witness proof or its coverage require an evidence revision.
const topologyEvidenceVersion = "1"

type ResolutionBinding struct {
	ViewIdentity     string               `json:"view_identity"`
	IssueKey         string               `json:"issue_key"`
	FindingID        string               `json:"finding_id"`
	Predicate        string               `json:"predicate"`
	PredicateVersion string               `json:"predicate_version"`
	RuleRevision     string               `json:"rule_revision"`
	EvidenceVersion  string               `json:"evidence_version"`
	WitnessDigest    string               `json:"witness_digest"`
	Coverage         []archfacts.Coverage `json:"coverage"`
}

type resolutionRecord struct {
	Binding ResolutionBinding                    `json:"binding"`
	Review  crosslang.AnchorObligationResolution `json:"review"`
}

type resolutionSubmission struct {
	Version string             `json:"version"`
	Records []resolutionRecord `json:"records"`
}

type resolutionPack struct {
	Version  string               `json:"version"`
	Topology TopologyEvidencePack `json:"topology"`
	Records  []resolutionRecord   `json:"records"`
}

type resolutionProof struct {
	digest    string
	witnesses []ScopedFact
}

func resolutionBindingFor(v *VerifiedPack, f Finding, fact ScopedFact) (ResolutionBinding, bool) {
	if v.ruleRevision == "" || fact.Coverage != archfacts.Complete || fact.Digest == nil {
		return ResolutionBinding{}, false
	}
	var coverage []archfacts.Coverage
	for _, at := range f.WitnessAnchors {
		pkg := v.source.facts.FilePackages[at.File]
		entry := archfacts.Coverage{Predicate: "go-types", Subject: pkg, State: v.source.facts.TypeCoverage[pkg]}
		if !slices.Contains(coverage, entry) {
			coverage = append(coverage, entry)
		}
	}
	slices.SortFunc(coverage, func(a, b archfacts.Coverage) int { return strings.Compare(a.Subject, b.Subject) })
	witness, err := json.Marshal(struct {
		Fact    string
		Anchors []archfacts.Anchor
	}{fact.Digest.ID(), f.WitnessAnchors})
	if err != nil {
		return ResolutionBinding{}, false
	}
	return ResolutionBinding{
		ViewIdentity: v.pack.Identity, IssueKey: fact.IssueKey, FindingID: f.ID,
		Predicate: f.Kind, PredicateVersion: topologyPredicateVersion,
		RuleRevision:    v.ruleRevision,
		EvidenceVersion: topologyEvidenceVersion, WitnessDigest: view.Digest(witness), Coverage: coverage,
	}, true
}

func validateResolutionsFor(ctx context.Context, v *VerifiedPack, version string, records []resolutionRecord, selected []Finding) (map[string]resolutionProof, []crosslang.AnchorObligationResolution, error) {
	findings, reviews, err := validateResolutionScopeFor(v, version, records, selected)
	if err != nil {
		return nil, nil, err
	}
	closed, witnesses, err := verifyResolutionRecordsFor(ctx, v, records, findings)
	if err != nil {
		return nil, nil, err
	}
	return buildResolutionProofsFor(v, closed, witnesses), reviews, nil
}

func validateResolutionScopeFor(v *VerifiedPack, version string, records []resolutionRecord, selected []Finding) (map[string]Finding, []crosslang.AnchorObligationResolution, error) {
	if version != ResolutionVersion || len(records) == 0 {
		return nil, nil, fmt.Errorf("expected %s with at least one record", ResolutionVersion)
	}
	if v.ruleRevision == "" {
		return nil, nil, fmt.Errorf("topology resolution requires a snapshot with versioned topology rules")
	}
	findings := make(map[string]Finding, len(selected))
	for _, f := range selected {
		findings[f.ID] = f
	}
	reviews := make([]crosslang.AnchorObligationResolution, 0, len(records))
	for _, record := range records {
		if _, ok := findings[record.Review.ObligationID]; !ok {
			return nil, nil, fmt.Errorf("review %s is outside the selected topology scope", record.Review.ObligationID)
		}
		reviews = append(reviews, record.Review)
	}
	if err := validateReviewsFor(v, reviews); err != nil {
		return nil, nil, err
	}
	return findings, reviews, nil
}

func verifyResolutionRecordsFor(ctx context.Context, v *VerifiedPack, records []resolutionRecord, findings map[string]Finding) (map[string]resolutionRecord, map[string]ScopedFact, error) {
	parsed := make(map[string]archfacts.LocalGo)
	closed := make(map[string]resolutionRecord)
	witnesses := make(map[string]ScopedFact)
	for _, record := range records {
		f := findings[record.Review.ObligationID]
		if record.Binding.RuleRevision != v.ruleRevision {
			return nil, nil, fmt.Errorf("resolution rule revision differs from the loaded snapshot for %s", f.ID)
		}
		fact := scopedFactContext(v, ctx, f, parsed)
		actual, ok := resolutionBindingFor(v, f, fact)
		if !ok {
			return nil, nil, fmt.Errorf("incomplete Go witness for resolution %s", f.ID)
		}
		if !reflect.DeepEqual(record.Binding, actual) {
			return nil, nil, fmt.Errorf("resolution binding differs from the live Go witness for %s", f.ID)
		}
		if closesReview(record.Review) {
			closed[f.ID] = resolutionRecord{Binding: actual, Review: record.Review}
			witnesses[f.ID] = fact
		}
	}
	return closed, witnesses, nil
}

func buildResolutionProofsFor(v *VerifiedPack, closed map[string]resolutionRecord, witnesses map[string]ScopedFact) map[string]resolutionProof {
	// Use the whole verified view. A file scope can show only one of several
	// findings with the same issue key.
	type group struct {
		records   []resolutionRecord
		witnesses []ScopedFact
	}
	groups := make(map[string]group)
	open := make(map[string]bool)
	for _, f := range v.pack.Findings {
		key := packIssueKey(v, f)
		if record, ok := closed[f.ID]; ok {
			g := groups[key]
			g.records = append(g.records, record)
			g.witnesses = append(g.witnesses, witnesses[f.ID])
			groups[key] = g
		} else {
			open[key] = true
		}
	}
	proofs := make(map[string]resolutionProof, len(groups))
	var proofBuf bytes.Buffer
	proofEnc := json.NewEncoder(&proofBuf)
	proofEnc.SetEscapeHTML(false)
	for key, g := range groups {
		if open[key] {
			continue
		}
		proofBuf.Reset()
		if err := proofEnc.Encode(g.records); err != nil {
			continue
		}
		proofs[key] = resolutionProof{digest: ResolutionVersion + ":" + view.Digest(bytes.TrimSuffix(proofBuf.Bytes(), []byte("\n"))), witnesses: g.witnesses}
	}
	return proofs
}

func (v *VerifiedPack) WriteReview(ctx context.Context, path, out string, rt policy.RuntimeConfig, scope Scope) error {
	raw, err := readJSON(path)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || v.source == nil {
		pack, err := reviewPack(v, ctx, raw, rt, scope)
		if err != nil {
			return err
		}
		return Write(out, pack)
	}
	var submission resolutionSubmission
	if err := strictDecode(raw, &submission); err != nil {
		return err
	}
	if _, _, err := validateResolutionsFor(ctx, v, submission.Version, submission.Records, scope.Findings); err != nil {
		return err
	}
	if err := v.pack.verifyView(ctx, v.pack.View.Root, rt); err != nil {
		return err
	}
	pack := *v.pack
	pack.Reviews = nil
	return WritePack(out, ".yct-topology-*", resolutionPack{
		Version: ResolutionVersion, Topology: pack, Records: submission.Records,
	})
}
